import exprees from 'express';
import bodyParser from 'body-parser';
import pg from 'pg';
import bcrypt from 'bcrypt';
import session from 'express-session';
import passport from 'passport';
import {Strategy} from 'passport-local';
import env from 'dotenv';



const app = exprees();
const saltRounds = Number(process.env.SALT_ROUNDS);
env.config();

const db = new pg.Client({
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT,
    cookie:{
      maxAge: 1000 * 60 * 60 * 24 *30
    }
});

db.connect()
  .then(() => console.log('Connected to the database'))
  .catch(err => console.error('Database connection error', err));

app.use(bodyParser.urlencoded({ extended: true }));
app.use(exprees.static('public'));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: true,
}));

app.use(passport.initialize());
app.use(passport.session());


app.get("/", function(req, res) {
  if (req.isAuthenticated()) {
    res.redirect("/home");
  }else{
    res.render("index.ejs");
  }
});

app.get("/signup", function(req, res) {
  if (req.isAuthenticated()) {
    res.redirect("/home");
  }else{
    res.render("signup.ejs");
  }
});

app.get("/login", function(req, res) {
  if (req.isAuthenticated()) {
    res.redirect("/home");
  }else{
    res.render("login.ejs");
  }
});
app.get("/home", function(req, res) {
  if (req.isAuthenticated()) {
    res.render("home.ejs");
  }else{
    res.redirect("/login");
  }
});

app.get("/logout", function(req, res) {
  req.logout(function(err) {
    if (err) { return err; }
    res.redirect('/');
  });
});

app.get("/profile", function(req, res) {
  if (req.isAuthenticated()) {
    res.render("profile.ejs", {user: req.user});
  }else{
    res.redirect("/login");
  }
});

app.post("/signup", async (req, res) => {
  try {
    const { username, password, email, name } = req.body;

    // Hash password
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    const insertQuery = `
      INSERT INTO users (username, password, email, fullName)
      VALUES ($1, $2, $3, $4)
    `;

    await db.query(insertQuery, [
      username,
      hashedPassword,
      email,
      name
    ]);

    res.redirect("/home");

  } catch (err) {
    console.error("Error registering user:", err);
    res.status(500).send("Error registering user");
  }
});

app.post("/login", passport.authenticate('local', {
  successRedirect: '/home',
  failureRedirect: '/login'
}));

passport.use(new Strategy(async function(username, password, cb){

  
  try {
    const selectQuery = `
      SELECT * FROM users WHERE username = $1
    `;
    const result = await db.query(selectQuery, [username]);

    if (result.rows.length === 0) {
      return cb(null, false);
    }else{
      const user = result.rows[0];
      const match = await bcrypt.compare(password, user.password);

      if (match) {
        return cb(null, user);
      } else {
        return cb(null, false);
      }
    }
  }catch (err) {
    console.error("Error logging in:", err);
     return cb(err);
  }

}));

passport.serializeUser(function(user, cb) {
  cb(null, user);
});

passport.deserializeUser(function(obj, cb) {
  cb(null, obj);
});
app.listen(3000, function() {
  console.log('Server is running on port 3000');
});