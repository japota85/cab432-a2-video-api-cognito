import { Router } from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import pool from "../config/db.js";
import { CognitoIdentityProviderClient, InitiateAuthCommand } from "@aws-sdk/client-cognito-identity-provider";
import { RespondToAuthChallengeCommand } from "@aws-sdk/client-cognito-identity-provider";
import crypto from "crypto";
import { CognitoJwtVerifier } from "aws-jwt-verify";

const router = Router();
const cognito = new CognitoIdentityProviderClient({ region: process.env.AWS_REGION });

// --- Config ---
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret-change-me";
if (!process.env.JWT_SECRET) {
  console.warn("[auth] JWT_SECRET not set; using insecure dev secret");
}
const JWT_EXPIRES_IN = "1h";

// --- Helpers ---
function signToken(user) {
  // Keep payload small; sub = subject (user id)
  return jwt.sign(
    { sub: user.id, email: user.email },
    JWT_SECRET,
  { expiresIn: JWT_EXPIRES_IN }
);

}
const verifier = CognitoJwtVerifier.create({
  userPoolId: process.env.COGNITO_USER_POOL_ID,
  clientId: process.env.COGNITO_CLIENT_ID,
  tokenUse: "id", // we will send the IdToken from /login
});

function bearer(header) {
  if (!header) return null;
  const [scheme, token] = header.split(" ");
  return scheme?.toLowerCase() === "bearer" ? token : null;
}

async function requireAuth(req, res, next) {
  try {
    const token = bearer(req.headers.authorization);
    if (!token) return res.status(401).json({ error: "Missing bearer token" });

    const payload = await verifier.verify(token); // throws if invalid/expired
    req.user = payload; // contains sub, email, etc.
    next();
  } catch (e) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

function generateSecretHash(username, clientId, clientSecret) {
  return crypto
    .createHmac("SHA256", clientSecret)
    .update(username + clientId)
    .digest("base64");
}

/**
 * POST /api/auth/login
 * Success: { token, user: { id, username } }
 */
//

router.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body ?? {};
    console.log("[auth] body =", req.body);

    if (!username || !password) {
      return res.status(400).json({ error: "username and password are required" });
    }

    const secretHash = generateSecretHash(
      username,
      process.env.COGNITO_CLIENT_ID,
      process.env.COGNITO_CLIENT_SECRET
    );

    const command = new InitiateAuthCommand({
      AuthFlow: "USER_PASSWORD_AUTH",
      ClientId: process.env.COGNITO_CLIENT_ID,
      AuthParameters: {
        USERNAME: username,
        PASSWORD: password,
        SECRET_HASH: secretHash,
      },
    });

    const response = await cognito.send(command);

    // If user has a temporary password you may get NEW_PASSWORD_REQUIRED here.
    if (response.ChallengeName === "NEW_PASSWORD_REQUIRED") {
      const challenge = new RespondToAuthChallengeCommand({
        ClientId: process.env.COGNITO_CLIENT_ID,
        ChallengeName: "NEW_PASSWORD_REQUIRED",
        Session: response.Session,
        ChallengeResponses: {
          USERNAME: username,
          NEW_PASSWORD: password,
          SECRET_HASH: secretHash,
        },
      });

    const finalResponse = await cognito.send(challenge);
    const token = finalResponse.AuthenticationResult?.IdToken;
    return res.json({ token });
    }

    // Normal login (not NEW_PASSWORD_REQUIRED)
    const authResult = response.AuthenticationResult;
      if (!authResult) {
      return res.status(401).json({ error: "Login failed" });
    }

    return res.json({
      message: "Login successful",
      tokens: {
        idToken: authResult.IdToken,
        accessToken: authResult.AccessToken,
        refreshToken: authResult.RefreshToken,
    },
  });
 
    } catch (err) {
      console.error("[auth] login error:", err);
      return res.status(500).json({ error: "Internal error" });
    }
  });

    /**
    * GET /api/auth/me
    * Header: Authorization: Bearer <token>
    * Success: { id, username }
    */
router.get("/me", requireAuth, (req, res) => {
  return res.json({
    message: "Token valid",
    user: {
      sub: req.user.sub,
      email: req.user.email,
    },
  });
});

export default router;
