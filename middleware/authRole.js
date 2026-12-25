const authorizeRole = (requirerole) => {
    return (req, res, next) => {
        if (req.user.role === requirerole) {
            return next();
        }
        else {
            return res.status(403).json({
                message: "unauthorized user"
            })
        }
    };
};
module.exports = { authorizeRole };