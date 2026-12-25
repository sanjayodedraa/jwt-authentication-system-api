
const authService = require("../services/authservices");
const { registerSchema, loginSchema } = require("../utils/Authvalidation")
const register = async (req, res, next) => {
    try {
        const validation = registerSchema.safeParse(req.body);

        if (!validation.success) {
            return res.status(400).json({
                message: "validation failed",
                errors: validation.errors.issues.map(issue => ({
                    field: issue.path.join("."),
                    message: issue.message
                }))
            });
        }

        const { name, email, password } = validation.data;

        const user = await authService.registerUser(
            name, email, password
        );
        return res.status(201).json({
            message: "registration successful",
            user
        });
    }

    catch (err) {
        next(err);
    }
}
const login = async (req, res, next) => {
    try {
        const validation = loginSchema.safeParse(req.body);
        if (!validation.success) {
            return res.status(400).json({
                message: "validation failed",
                errors: validation.error.issues.map(issue => ({
                    field: issue.path.join("."),
                    message: issue.message
                }))
            });
        }

        const { email, password } = validation.data;
        const user = await authService.loginUser(email, password);
        if (!user) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        };
        return res.status(200).json({
            message: "login successful",
            user: user.user,
            accessToken: user.accessToken,
            refreshToken: user.refreshToken
        });
    } catch (err) {
        next(err);
    }
};

const refresh = async (req, res, next) => {
    try {
        const refreshToken = req.body.refreshToken;
        const result = await authService.refreshAccessToken(refreshToken);

        if (!result) {
            return res.status(401).json({
                message: "Invalid or expired refresh token"
            });
        }
        return res.status(200).json({
            message: "Token refreshed successfully",
            accessToken: result.accessToken,
            refreshToken: result.refreshToken
        });
    } catch (error) {
        next(error);
    }
}


const logout = async (req, res, next) => {

    try {
        const refreshToken = req.body.refreshToken;

        if (!refreshToken) {
            return res.status(400).json({
                message: "Refresh token is required"
            });
        }
console.log("Controller received:", req.body.refreshToken);
console.log("Type:", typeof req.body.refreshToken);
        const success = await authService.logoutUser(refreshToken);

        if (!success) {
            return res.status(401).json({
                message: "Invalid or already revoked refresh token"
            });
        }

        return res.status(200).json({
            message: "Logged out successfully"
        });

    } catch (error) {
        next(error);
    }
};

module.exports = { register, login, refresh, logout};