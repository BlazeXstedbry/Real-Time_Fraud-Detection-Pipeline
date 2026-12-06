/**
 * Firebase Authentication & Security Configuration
 * 
 * Provides Google OAuth authentication, session persistence, and Firestore role verification.
 * Note: Never store service account keys or private secrets in frontend code.
 */

// Live Firebase Web App configuration for project: rtf-detection-pipeline
const firebaseConfig = {
  apiKey: window.ENV_FIREBASE_API_KEY || "AIzaSyDKTYZl_BYuTjzfDE4GZuVDvOgqAfB0XHw",
  authDomain: "rtf-detection-pipeline.firebaseapp.com",
  projectId: "rtf-detection-pipeline",
  storageBucket: "rtf-detection-pipeline.firebasestorage.app",
  messagingSenderId: "1006531620099",
  appId: "1:1006531620099:web:d8deda2b0995176dfd8d36",
  measurementId: "G-TQBN9HNNV4"
};

// Authorized Risk Admin emails (enforced strictly via backend & security rules)
const AUTHORIZED_ADMIN_EMAILS = [
  "avyukt.blazex@gmail.com",
  "tanay1453ag@gmail.com"
];

// Check if Firebase credentials have been configured with a live project
function isFirebaseConfigured() {
  return firebaseConfig.apiKey && !firebaseConfig.apiKey.includes("DEMO_KEY");
}

// Initialize Firebase App safely
let firebaseApp = null;
let firebaseAuth = null;
let firestoreDb = null;

try {
  if (typeof firebase !== "undefined") {
    firebaseApp = firebase.initializeApp(firebaseConfig);
    firebaseAuth = firebase.auth();
    firestoreDb = firebase.firestore ? firebase.firestore() : null;
    console.log("Firebase initialized successfully");
  }
} catch (e) {
  console.warn("Firebase initialization deferred:", e.message);
}

window.FirebaseManager = {
  config: firebaseConfig,
  isConfigured: isFirebaseConfigured,
  auth: firebaseAuth,
  db: firestoreDb,
  adminEmails: AUTHORIZED_ADMIN_EMAILS
};
