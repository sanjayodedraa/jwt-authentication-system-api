const jwt = require("jsonwebtoken");

const authenticateToken = (req, res, next) => {

    const authHeader = req.headers.authorization;

    const token = authHeader && authHeader.startsWith("Bearer ")
        ? authHeader.split(" ")[1]
        : null
        
    if (!token) {
        return res.status(401).json({
            message: "authentication token required "
        });
    }
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        req.user = {
            id: decoded.sub,
            role: decoded.role
        };
        next();
    } catch (error) {
        return res.status(401).json({
            message: "invalid or token expired"
        });
    }
};

const {authstudprofile}  = (req,res,next)=>{
    if(req.user.role=="teacher"){
        return next()
    }
    if(req.user.role===Number(req.param.id)){
                return next()
    }
    return res.status(403).json({
        message:"you cannot access this profile"
    });
}
module.exports = { authenticateToken };