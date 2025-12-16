import { Request, Response } from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { User } from "../models/User";
import { createAccessToken, createRefreshToken } from "../utils/jwt";

// REGISTER
export const register = async (req: Request, res: Response) => {
  try {
    const { name, email, password, role } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "All fields are required" });
    }

    const allowedRoles = ["admin", "superuser", "simpleuser"];
    const userRole = allowedRoles.includes(role) ? role : "simpleuser";

    const exists = await User.findOne({ email });
    if (exists)
      return res.status(400).json({ message: "Email already exists" });

    const hash = await bcrypt.hash(password, 10);

    const newUser = await User.create({
      name,
      email,
      passwordHash: hash,
      role: userRole,
    });

    res.status(201).json({
      message: "User registered successfully",
      user: {
        id: newUser._id,
        name: newUser.name,
        email: newUser.email,
        role: newUser.role,
      },
    });
  } catch (err) {
    console.error("Register Error:", err);
    res.status(500).json({ message: "Server error" });
  }
};

// LOGIN
export const login = async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body;

    const user: any = await User.findOne({ email });
    if (!user)
      return res.status(400).json({ message: "Invalid credentials" });

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match)
      return res.status(400).json({ message: "Invalid credentials" });

    // FIXED: Convert ID to string and pass the role
    const accessToken = createAccessToken(user._id.toString(), user.role);
    const refreshToken = createRefreshToken(user._id.toString());

    user.refreshToken = refreshToken;
    await user.save();

    res.cookie("jid", refreshToken, {
      httpOnly: true,
      secure: false, // Set to true in production (https)
      sameSite: "lax",
    });

    res.json({
      accessToken,
      user: { id: user._id, name: user.name, role: user.role },
    });
  } catch (err) {
    console.error("Login Error:", err);
    res.status(500).json({ message: "Server error" });
  }
};

// REFRESH TOKEN
export const refreshToken = async (req: Request, res: Response) => {
  const token = req.cookies.jid;

  if (!token)
    return res.status(401).json({ message: "No refresh token provided" });

  jwt.verify(
    token,
    process.env.REFRESH_TOKEN_SECRET as string,
    async (err: any, decoded: any) => {
      if (err)
        return res.status(403).json({ message: "Invalid refresh token" });

      const user: any = await User.findById(decoded.id);

      if (!user || user.refreshToken !== token)
        return res.status(403).json({ message: "Refresh token expired" });

      // FIXED: Pass both ID and Role here
      const newAccessToken = createAccessToken(user._id.toString(), user.role);
      const newRefreshToken = createRefreshToken(user._id.toString());

      user.refreshToken = newRefreshToken;
      await user.save();

      res.cookie("jid", newRefreshToken, {
        httpOnly: true,
        secure: false, // Set to true in production
        sameSite: "lax",
      });

      res.json({ accessToken: newAccessToken });
    }
  );
};

// LOGOUT
export const logout = async (req: Request, res: Response) => {
  res.clearCookie("jid");
  res.json({ message: "Logged out" });
};