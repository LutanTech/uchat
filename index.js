require("dotenv").config()

const express = require("express")
const http = require("http")
const { Server } = require("socket.io")
const path = require("path")
const cookieParser = require("cookie-parser")
const { all, run, get } = require("./lib/database")
const fs = require("fs")
const multer = require("multer")
const jwt = require("jsonwebtoken")
const app = express()
const server = http.createServer(app)
const io = new Server(server)
const cors=require("cors")
const crypto=require("crypto")

app.use(cors({
	origin:true,
	methods:["GET","POST","DELETE"],
	allowedHeaders:["Content-Type","X-API-Key"]
}))

const sqliteAdmin=require("./lib/sqlite-admin")
app.use("/db",sqliteAdmin)
app.use(express.urlencoded({extended:false}))

app.use(express.json({ limit: "25mb" }))
app.use(express.static("public"))
app.use(cookieParser())
const MEDIA_DIR=path.join(__dirname,'lib',"uploads")

app.use("/uploads",express.static(MEDIA_DIR))
app.use("/uploads",express.static(MEDIA_DIR))


app.get("/",async(req,res)=>{
    return res.sendFile(
        path.join(__dirname,"public","index.html")
    )
})


app.get("/register",async(req,res)=>{
    return res.sendFile(
        path.join(__dirname,"public","register.html")
    )
})


app.get("/api/restart",async(req,res)=>{
    res.json({success:true,message:"Restarting..."});
    
    setTimeout(()=>{

        process.exit(0);
    },500);
});

async function restart(){
    setTimeout(()=>{
        process.exit(0);
    },500);
}

const PORT=process.env.PORT||3000

async function startServer(){

    server.listen(PORT,()=>{
        console.log(`Server running on port ${PORT}`)
    })
}

startServer()

module.exports={app,server}