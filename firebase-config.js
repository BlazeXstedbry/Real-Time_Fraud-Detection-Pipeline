/**
 * Real-Time Fraud Detection Pipeline (PST_AD_171)
 * Firebase Authentication & Security Configuration
 * 
 * Provides Google OAuth authentication, session persistence, and Firestore role verification.
 * Note: Never store service account keys or private secrets in frontend code.
 */

// Replace these placeholders with your Firebase project credentials from the Firebase Console
const firebaseConfig = {
  apiKey: window.ENV_FIREBASE_API_KEY || "AIzaSy_DEMO_KEY_REPLACE_WITH_YOUR_FIREBASE_KEY",
  authDomain: "fraud-pipeline-pst-ad-171.firebaseapp.com",
  projectId: "fraud-pipeline-pst-ad-171",
  storageBucket: "fraud-pipeline-pst-ad-171.appspot.com",
  messagingSenderId: "109876543210",
  appId: "1:109876543210:web:9876543210abcdef"
};

// Authorized Risk Admin emails (enforced strictly via backend & security rules)
const AUTHORIZED_ADMIN_EMAILS = [
  "avyukt.blazex@gmail.com",
  "tanay.pstju26@medhaviskillsuniversity.edu.in"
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
