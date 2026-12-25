require("dotenv").config();

const express = require("express");
const db = require("./config/db");

const authroutes = require("./routes/authroutes");

const app = express();
app.use(express.json());
app.use("/auth",authroutes);

app.get("/",(req,res)=>{
    res.json({
        message:"AuthAPI is running"
    });
});

app.get("/test-db",async(req,res,next)=>{
    try{
        const [rows] = await db.query("select 1 as result");

        res.json({
            message:"Database connected",
            result:rows[0].result
        })
    }
    catch(err){
        next(err);
    }
});

const PORT = 3000;

app.listen(PORT,()=>{
    console.log(`Authapi running on port ${PORT}`);
})