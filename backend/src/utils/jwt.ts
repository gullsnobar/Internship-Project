import jwt from "jsonwebtoken";

// Updated interface to include 'role'
interface TokenPayload {
  id: string;
  role: string;
}

// Create a short-lived Access Token
// NOW REQUIRES ROLE: Pass role here so it can be checked in middleware
export const createAccessToken = (id: string, role: string): string => {
  return jwt.sign(
    { id, role }, 
    process.env.ACCESS_TOKEN_SECRET as string,
    { expiresIn: "15m" }
  );
};

// Create a long-lived Refresh Token
export const createRefreshToken = (id: string): string => {
  return jwt.sign(
    { id },
    process.env.REFRESH_TOKEN_SECRET as string,
    { expiresIn: "7d" }
  );
};

// NEW: Verify Access Token (This was missing)
export const verifyAccessToken = (token: string): TokenPayload => {
  try {
    const decoded = jwt.verify(
      token,
      process.env.ACCESS_TOKEN_SECRET as string
    ) as TokenPayload;
    return decoded;
  } catch (err) {
    throw new Error("Invalid Access Token");
  }
};

// Verify Refresh Token
export const verifyRefreshToken = (token: string): TokenPayload => {
  try {
    const decoded = jwt.verify(
      token,
      process.env.REFRESH_TOKEN_SECRET as string
    ) as TokenPayload;
    return decoded;
  } catch (err) {
    throw new Error("Invalid Refresh Token");
  }
};