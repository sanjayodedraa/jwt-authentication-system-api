const express = require("express");
const { authenticateToken } = require("../middleware/authmiddleware");
 const router = express.Router();
 const {authorizeRole} = require("../middleware/authRole");

 const {register,login, refresh,logout}= require("../controller/authcontroller");


router.post("/register", register);
router.post("/login", login);
router.post("/refresh", refresh);
router.post("/logout", logout);

router.get("/me",authenticateToken,(req,res)=>{
    res.json({
        message:"you are authenticated",
        userId: req.user.id
    });
});

router.get("/admin",
    authenticateToken,
    authorizeRole("admin"),
    (req,res)=>{
        res.json({
            message:"welcome admin",
            user: req.user
        });
    }
)

 module.exports = router;