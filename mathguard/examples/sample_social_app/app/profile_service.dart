import 'package:cloud_firestore/cloud_firestore.dart';

class ProfileService {
  final FirebaseFirestore _firestore = FirebaseFirestore.instance;

  Future<void> updateUserProfile({
    required String userId,
    required String username,
    required String avatarUrl,
    required String email,
    required double walletBalance,
  }) async {
    await _firestore.collection('users').doc(userId).set({
      'username': username,
      'avatarUrl': avatarUrl,
      'email': email,
      'walletBalance': walletBalance,
    });
  }

  Future<void> createFlash({
    required String flashId,
    required String authorId,
    required String mediaUrl,
  }) async {
    await _firestore.collection('flashes').doc(flashId).set({
      'authorId': authorId,
      'mediaUrl': mediaUrl,
      'createdAt': FieldValue.serverTimestamp(),
    });
  }
}
