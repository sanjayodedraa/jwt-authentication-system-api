const db = require("../config/db");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const registerUser = async (name, email, password) => {
    // console.log("service received", name, email, password);
    // 1. Check whether email already exists
    const [users] = await db.query("select id from users where email = ?", [email]);



    if (users.length > 0) {
        throw new Error("Email already registered");
    }
    // 2. Hash password
    const passwordHash = await bcrypt.hash(password, 10);
    // 3. Insert user into database
    const [result] = await db.query("insert into users (name,email,password_hash) values (?,?,?)", [name, email, passwordHash]);

    //4 return safe user information
    return {
        id: result.insertId, name, email
    };
};
const loginUser = async (email, password) => {
    const [users] = await db.query(
        "SELECT id,name,email,password_hash,role FROM users WHERE email = ?", [email]
    );
    if (users.length === 0) {
        return null;
    }
    const user = users[0];
    const isMatch = await bcrypt.compare(password, user.password_hash);

    if (!isMatch) {
        return null;
    }

    const refreshToken = await createRefreshToken(user.id);

    const accessToken = jwt.sign(
        {
            sub: user.id,
            role: user.role
        },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRES_IN }
    )
    return {
        user: {
            id: user.id,
            name: user.name,
            email: user.email
        },
        accessToken, refreshToken
    };
};

// Refresh token generation


const createRefreshToken = async (userId) => {

    const refreshToken = crypto.randomBytes(64).toString("hex");

    const tokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

    await db.query("INSERT INTO refresh_tokens(user_id,token_hash,expires_at) VALUES(?,?,?)", [userId, tokenHash, expiresAt]);
    return refreshToken;
};

// refreshaccesstoken generation 


const refreshAccessToken = async (refreshToken) => {

    const tokenHash = crypto
        .createHash("sha256")
        .update(refreshToken)
        .digest("hex");

    const [tokens] = await db.query(
        `SELECT
        rt.id AS refresh_token_id,
        u.id AS user_id,
        u.role
    FROM refresh_tokens rt
    JOIN users u ON rt.user_id = u.id
    WHERE rt.token_hash = ?
    AND rt.expires_at > NOW()`,
        [tokenHash]
    );
    // 3. Check validity
    if (tokens.length === 0) {
        return null;
    }

    // 4. Extract token record
    const token = tokens[0];
    // 5. Generate access token
    const accessToken = jwt.sign(
        {
            sub: token.user_id,
            role: token.role
        },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    let newRefreshToken;
    const connection = await db.getConnection();
    try {
        await connection.beginTransaction();

        const [result] = await connection.query(
            ` DELETE FROM refresh_tokens
WHERE id = ? AND token_hash = ? AND expires_at > NOW()`,
            [token.refresh_token_id, tokenHash]
        );

        if (result.affectedRows === 0) {
            await connection.rollback();
            return null;
        };
        newRefreshToken = crypto.randomBytes(64).toString("hex");
        const newTokenHash = crypto
            .createHash("sha256")
            .update(newRefreshToken)
            .digest("hex");


        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

        await connection.query(
            `INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
     VALUES (?, ?, ?)`,
            [token.user_id, newTokenHash, expiresAt]
        );
        // Database operations go here

        await connection.commit();
    } catch (error) {
        await connection.rollback();
        throw error;
    } finally {
        connection.release();
    };
    return {
        accessToken,
        refreshToken: newRefreshToken
    };
};

const logoutUser = async (refreshToken) => {
    const refreshTokenHash = crypto
        .createHash("sha256")
        .update(refreshToken)
        .digest("hex");

    const [result] = await db.query(
        ` DELETE FROM refresh_tokens
WHERE token_hash = ? `,
        [refreshTokenHash]
    );

    if (result.affectedRows === 0) {
        return null;
    };
    return result.affectedRows > 0;
}

module.exports = {
    registerUser, loginUser, createRefreshToken, refreshAccessToken, logoutUser
};