import fs from "node:fs";
import { initializeTestEnvironment } from "@firebase/rules-unit-testing";
import {
  Timestamp,
  arrayRemove,
  arrayUnion,
  collection,
  collectionGroup,
  deleteDoc,
  deleteField,
  doc,
  getDoc,
  getDocs,
  increment,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  setLogLevel,
  updateDoc,
  where,
} from "firebase/firestore";

function flattenArrayElements(arr) {
  const flat = [];
  for (const item of arr) {
    const hv = hydrateValue(item);
    if (Array.isArray(hv)) {
      for (const sub of hv) {
        if (!Array.isArray(sub)) flat.push(sub);
      }
    } else {
      flat.push(hv);
    }
  }
  return flat;
}

function hydrateValue(val) {
  if (val === null || val === undefined) return val;
  if (Array.isArray(val)) return flattenArrayElements(val);
  if (typeof val === "object") {
    if (val.__mathguard_type__ === "timestamp") {
      return Timestamp.fromMillis(Number(val.millis || Date.now()));
    }
    if (val.__mathguard_field_value__) {
      const kind = String(val.__mathguard_field_value__);
      if (kind === "increment") return increment(Number(val.delta ?? 1));
      if (kind === "serverTimestamp") return serverTimestamp();
      if (kind === "delete") return deleteField();
      if (kind === "arrayUnion") {
        const elems = Array.isArray(val.elements) ? flattenArrayElements(val.elements) : ["item_1"];
        return arrayUnion(...elems);
      }
      if (kind === "arrayRemove") {
        const elems = Array.isArray(val.elements) ? flattenArrayElements(val.elements) : ["item_1"];
        return arrayRemove(...elems);
      }
    }
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = hydrateValue(v);
    }
    return out;
  }
  return val;
}

function sanitizeCreatePayload(rawPayload) {
  const out = {};
  for (const [k, v] of Object.entries(rawPayload || {})) {
    if (v && typeof v === "object" && v.__mathguard_field_value__ === "delete") {
      continue;
    }
    if (k.includes(".")) {
      const parts = k.split(".").filter(Boolean);
      let cur = out;
      for (let i = 0; i < parts.length - 1; i += 1) {
        if (!cur[parts[i]] || typeof cur[parts[i]] !== "object" || Array.isArray(cur[parts[i]])) {
          cur[parts[i]] = {};
        }
        cur = cur[parts[i]];
      }
      if (parts.length > 0) {
        cur[parts[parts.length - 1]] = hydrateValue(v);
      }
    } else {
      out[k] = hydrateValue(v);
    }
  }
  return out;
}

function sanitizeSeedData(rawData) {
  const out = {};
  for (const [k, v] of Object.entries(rawData || {})) {
    if (v && typeof v === "object" && v.__mathguard_field_value__ === "increment") {
      out[k] = Number(v.delta ?? 0);
    } else if (v && typeof v === "object" && v.__mathguard_field_value__ === "arrayUnion") {
      out[k] = Array.isArray(v.elements) ? v.elements.map(hydrateValue) : [];
    } else if (v && typeof v === "object" && v.__mathguard_field_value__ === "serverTimestamp") {
      out[k] = Timestamp.fromMillis(1700000000000);
    } else if (v && typeof v === "object" && v.__mathguard_field_value__ === "delete") {
      continue;
    } else {
      out[k] = hydrateValue(v);
    }
  }
  return out;
}

function buildQueryConstraints(rawFilters) {
  const constraints = [];
  for (const qf of Array.isArray(rawFilters) ? rawFilters : []) {
    if (!qf || !qf.kind) continue;
    if (qf.kind === "where" && qf.field && qf.op) {
      constraints.push(where(String(qf.field), String(qf.op), hydrateValue(qf.value)));
    } else if (qf.kind === "orderBy" && qf.field) {
      constraints.push(orderBy(String(qf.field), qf.direction === "desc" ? "desc" : "asc"));
    } else if (qf.kind === "limit" && Number.isFinite(Number(qf.value))) {
      constraints.push(limit(Math.max(1, Number(qf.value))));
    }
  }
  return constraints;
}

function isPermissionDenied(err) {
  if (!err) return false;
  const code = String(err.code || "").toLowerCase();
  const msg = String(err.message || err).toLowerCase();
  return (
    code === "permission-denied" ||
    code === "firestore/permission-denied" ||
    msg.includes("permission_denied") ||
    msg.includes("permission-denied") ||
    msg.includes("false for 'get'") ||
    msg.includes("false for 'list'") ||
    msg.includes("false for 'create'") ||
    msg.includes("false for 'update'") ||
    msg.includes("false for 'delete'")
  );
}

function parseHostPort(batch) {
  const envHost = process.env.FIRESTORE_EMULATOR_HOST;
  if (envHost && envHost.includes(":")) {
    const idx = envHost.lastIndexOf(":");
    const host = envHost.slice(0, idx);
    const port = Number(envHost.slice(idx + 1));
    if (host && Number.isFinite(port) && port > 0) {
      return { host, port };
    }
  }
  if (batch.host && batch.port) {
    return { host: String(batch.host), port: Number(batch.port) };
  }
  return null;
}

async function runBatch() {
  const batchFile = process.env.MATHGUARD_BATCH_FILE || process.argv[2];
  const resultFile = process.env.MATHGUARD_RESULT_FILE || process.argv[3];
  if (!batchFile || !resultFile) {
    throw new Error("Usage: node runner.mjs <batch.json> <result.json>");
  }

  const batch = JSON.parse(fs.readFileSync(batchFile, "utf8"));
  const rulesText = fs.readFileSync(batch.rules_path, "utf8");
  const hp = parseHostPort(batch);

  try {
    setLogLevel("silent");
  } catch {
    // Ignore if unsupported by SDK build
  }

  const envConfig = {
    projectId: batch.project_id || "mathguard-replay",
    firestore: hp
      ? { rules: rulesText, host: hp.host, port: hp.port }
      : { rules: rulesText },
  };

  let testEnv;
  const results = [];

  try {
    testEnv = await initializeTestEnvironment(envConfig);
    if (hp) {
      await testEnv.clearFirestore();
    }
    let dbDirty = false;

    for (const tc of batch.cases || []) {
      const caseId = tc.case_id;
      try {
        if (dbDirty) {
          await testEnv.clearFirestore();
          dbDirty = false;
        }

        const seedDocs = Array.isArray(tc.seed_docs) ? tc.seed_docs : [];
        if (seedDocs.length > 0) {
          dbDirty = true;
          await testEnv.withSecurityRulesDisabled(async (adminCtx) => {
            const adminDb = adminCtx.firestore();
            await Promise.all(
              seedDocs
                .filter((sd) => sd && sd.path)
                .map((sd) => setDoc(doc(adminDb, sd.path), sanitizeSeedData(sd.data || {})))
            );
          });
        }

        const callerCtx = tc.auth
          ? testEnv.authenticatedContext(
              String(tc.auth.uid),
              tc.auth.token ? hydrateValue(tc.auth.token) : {}
            )
          : testEnv.unauthenticatedContext();
        const db = callerCtx.firestore();

        const op = String(tc.operation || "read").toLowerCase();
        if (op === "create" || op === "update" || op === "delete" || op === "write") {
          dbDirty = true;
        }
        if (op === "read" || op === "get") {
          await getDoc(doc(db, tc.target_path));
        } else if (op === "list") {
          const baseRef = tc.is_collection_group
            ? collectionGroup(db, tc.collection_group_name || tc.collection_path)
            : collection(db, tc.collection_path);
          const constraints = buildQueryConstraints(tc.query_filters);
          const qRef = constraints.length > 0 ? query(baseRef, ...constraints) : baseRef;
          await getDocs(qRef);
        } else if (op === "create") {
          await setDoc(doc(db, tc.target_path), sanitizeCreatePayload(tc.payload || {}));
        } else if (op === "update") {
          await updateDoc(doc(db, tc.target_path), hydrateValue(tc.payload || {}));
        } else if (op === "delete") {
          await deleteDoc(doc(db, tc.target_path));
        } else if (op === "write") {
          if (tc.write_mode === "update") {
            await updateDoc(doc(db, tc.target_path), hydrateValue(tc.payload || {}));
          } else {
            await setDoc(doc(db, tc.target_path), sanitizeCreatePayload(tc.payload || {}));
          }
        } else {
          results.push({
            case_id: caseId,
            status: "REPLAY_ERROR",
            details: `Unsupported replay operation '${op}'`,
          });
          continue;
        }

        results.push({
          case_id: caseId,
          status: "CONFIRMED_EXPLOIT",
          details: `Firestore Emulator allowed ${op.toUpperCase()} on '${tc.target_path || tc.collection_path}' as ${tc.auth ? `uid='${tc.auth.uid}'` : "unauthenticated"}`,
        });
      } catch (err) {
        if (isPermissionDenied(err)) {
          results.push({
            case_id: caseId,
            status: "BLOCKED_BY_ENGINE",
            details: `Firestore Emulator denied ${String(tc.operation || "read").toUpperCase()} on '${tc.target_path || tc.collection_path}' (${err.code || "permission-denied"})`,
          });
        } else {
          results.push({
            case_id: caseId,
            status: "REPLAY_ERROR",
            details: `Firestore Emulator runtime error on '${tc.target_path || tc.collection_path}': ${err?.message || String(err)}`,
          });
        }
      }
    }
    fs.writeFileSync(resultFile, JSON.stringify({ results }, null, 2), "utf8");
  } finally {
    if (testEnv) {
      try {
        await Promise.race([
          testEnv.cleanup(),
          new Promise((resolve) => setTimeout(resolve, 600)),
        ]);
      } catch {
        // Ignore cleanup errors
      }
    }
  }
}

runBatch()
  .then(() => {
    process.exit(0);
  })
  .catch((err) => {
  const resultFile = process.env.MATHGUARD_RESULT_FILE || process.argv[3];
  const msg = err?.stack || err?.message || String(err);
  if (resultFile) {
    try {
      fs.writeFileSync(resultFile, JSON.stringify({ fatal_error: msg, results: [] }), "utf8");
    } catch {
      // Ignore secondary write error
    }
  }
  console.error(msg);
  process.exit(1);
});
