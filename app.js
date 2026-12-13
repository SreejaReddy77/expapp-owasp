var express               =  require('express'),
      expSession            =  require("express-session"),
      app                   =  express(),
      mongoose              =  require("mongoose"),
      passport              =  require("passport"),
      bodyParser            =  require("body-parser"),
      LocalStrategy         =  require("passport-local"),
      User                  =  require("./models/user")
var mongoSanitize = require("express-mongo-sanitize");
var rateLimit = require("express-rate-limit").rateLimit;
var xss = require("xss");
var helmet = require("helmet");
var sessionSecret = process.env.SESSION_SECRET || "development-only-secret-change-me";

if (process.env.NODE_ENV === "production" && !process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET must be set in production");
}

var authRateLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: { error: "Too many authentication attempts. Please try again later." }
});

function sanitizeXss(value, fieldName) {
    if (typeof value === "string") {
        return fieldName === "password" ? value : xss(value);
    }
    if (Array.isArray(value)) {
        return value.map(function (item) { return sanitizeXss(item, fieldName); });
    }
    if (value && typeof value === "object") {
        return Object.fromEntries(
            Object.entries(value).map(function (entry) {
                return [entry[0], sanitizeXss(entry[1], entry[0])];
            })
        );
    }
    return value;
}

//Connecting database
mongoose.connect("mongodb://localhost/auth_demo");

app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(bodyParser.urlencoded({ extended: true, limit: "10kb" }));
app.use((req, res, next) => {
    mongoSanitize.sanitize(req.body);
    var sanitizedQuery = mongoSanitize.sanitize(req.query);
    Object.defineProperty(req, "query", {
        configurable: true,
        enumerable: true,
        value: sanitizedQuery
    });
    if (req.body) {
        req.body = sanitizeXss(req.body);
    }
    next();
});

app.use(expSession({
    secret: sessionSecret,
    resave: false,
    saveUninitialized: true,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 10 * 60 * 1000
    }
}));

passport.serializeUser(User.serializeUser());       //session encoding
passport.deserializeUser(User.deserializeUser());   //session decoding
passport.use(new LocalStrategy(User.authenticate()));
app.set("view engine","ejs");
app.use(passport.initialize());
app.use(passport.session());
app.use(express.static("public"));


//=======================
//      O W A S P
//=======================


//=======================
//      R O U T E S
//=======================
app.get("/", (req,res) =>{
    res.render("home");
})
app.get("/userprofile" ,(req,res) =>{
    res.render("userprofile");
})
//Auth Routes
app.get("/login",(req,res)=>{
    res.render("login");
});
app.post("/login", authRateLimit, passport.authenticate("local",{
    successRedirect:"/userprofile",
    failureRedirect:"/login"
}),function (req, res){
});
app.get("/register",(req,res)=>{
    res.render("register", { errors: {}, formData: {} });
});

app.post("/register", authRateLimit, async (req,res)=>{
    var body = req.body || {};
    var formData = {
        username: typeof body.username === "string" ? body.username.trim() : "",
        email: typeof body.email === "string" ? body.email.trim() : "",
        phone: typeof body.phone === "string" ? body.phone.trim() : ""
    };
    var password = typeof body.password === "string" ? body.password : "";
    var errors = {};

    if (!/^[A-Za-z0-9_]{3,20}$/.test(formData.username)) {
        errors.username = "Use 3–20 characters: letters, numbers, and underscores only.";
    }
    if (password.length < 12 || password.length > 128 ||
        !/[a-z]/.test(password) || !/[A-Z]/.test(password) ||
        !/\d/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
        errors.password = "Use 12–128 characters with an uppercase letter, a lowercase letter, a number, and a symbol.";
    }

    if (Object.keys(errors).length > 0) {
        return res.status(400).render("register", { errors, formData });
    }

    try {
        await User.register(
            new User({ username: formData.username, email: formData.email, phone: formData.phone }),
            password
        );
        passport.authenticate("local")(req,res,function(){
            res.redirect("/login");
        });
    } catch (err) {
        console.error("Registration failed:", err);
        if (err.name === "UserExistsError") {
            return res.status(409).render("register", {
                errors: { username: "That username is already taken." },
                formData
            });
        }
        return res.status(500).render("register", {
            errors: { form: "We could not create your account. Please try again." },
            formData
        });
    }
})
app.get("/logout",(req,res)=>{
    req.logout();
    res.redirect("/");
});
function isLoggedIn(req,res,next) {
    if(req.isAuthenticated()){
        return next();
    }
    res.redirect("/login");
}

//Listen On Server
app.listen(process.env.PORT || 3000,function (err) {
    if(err){
        console.log(err);
    }else {
        console.log("Server Started At Port 3000");
    }
});