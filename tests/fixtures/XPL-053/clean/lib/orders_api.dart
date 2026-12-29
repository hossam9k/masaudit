import 'package:cloud_firestore/cloud_firestore.dart';

Query orders(String name) => FirebaseFirestore.instance.collection('orders').where('name', isEqualTo: name);
