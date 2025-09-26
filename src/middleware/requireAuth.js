// src/middleware/requireAuth.js
import { CognitoJwtVerifier } from "aws-jwt-verify";

// Create a verifier for Cognito pool
const verifier = CognitoJwtVerifier.create({
  userPoolId: process.env.COGNITO_USER_POOL_ID,
  clientId: process.env.COGNITO_CLIENT_ID,
  tokenUse: "id",
});

// Helper: extract Bearer token
function bearer(header) {
  if (!header) return null;
  const [scheme, token] = header.split(" ");
  return scheme?.toLowerCase() === "bearer" ? token : null;
}

// Middleware
export default async function requireAuth(req, res, next) {
  try {
    const token = bearer(req.headers.authorization);
    if (!token) {
      return res.status(401).json({ error: "Missing bearer token" });
    }

    // throws if invalid/expired
    const payload = await verifier.verify(token);
   
     // attach user info
    req.user = payload;
    next();
  } catch (err) {
    console.error("[auth] token verification failed:", err);
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}
