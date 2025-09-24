import jwt from "jsonwebtoken";
import jwkToPem from "jwk-to-pem";


const region = process.env.AWS_REGION;
const userPoolId = process.env.COGNITO_USER_POOL_ID;
const clientId = process.env.COGNITO_CLIENT_ID;

let pems = null;

async function getPems() {
  if (pems) return pems;
  const url = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}/.well-known/jwks.json`;
  const res = await fetch(url);
  const { keys } = await res.json();
  pems = {};
  for (const key of keys) {
    pems[key.kid] = jwkToPem(key);
  }
  return pems;
}

export async function requireAuth(req, res, next) {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ error: "Missing token" });

    const decodedHeader = jwt.decode(token, { complete: true });
    if (!decodedHeader) return res.status(401).json({ error: "Invalid token" });

    const kid = decodedHeader.header.kid;
    const pems = await getPems();
    const pem = pems[kid];
    if (!pem) return res.status(401).json({ error: "Invalid token (unknown kid)" });

    jwt.verify(token, pem, { audience: clientId }, (err, payload) => {
      if (err) return res.status(401).json({ error: "Unauthorized" });
      req.user = payload; // contains sub, email, groups, etc.
      next();
    });
  } catch (err) {
    console.error("[auth] verify error:", err);
    return res.status(500).json({ error: "Auth check failed" });
  }
}
