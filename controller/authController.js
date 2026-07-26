const User = require("../models/User");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const register = async (req, res) => {
    try {
        // Taking email from request
        const { email, password } = req.body;

        // Validate if user have created email and password
        if (!email || !password) {
            return res
                .status(400)
                .json({ message: "Email and password are required" });
        }

        // Converts email into LowerCase
        const lowerCaseEmail = email.toLowerCase();

        // Checks whether the user already exists or not
        const existingUser = await User.findOne({
            email: lowerCaseEmail,
        });

        if (existingUser) {
            return res.status(400).json({ message: "User already exists" });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create user in MongoDB
        const newUser = await User.create({
            email: lowerCaseEmail,
            password: hashedPassword,
        });

        return res.status(201).json({
            message: "User registered successfully",
            user: newUser.email,
        });

    } catch (error) {
        console.error(error);
        return res.status(500).json({ message: "Internal server error" });
    }
};


const login = async (req, res) => {
    try {
        const email = req.body.email;
        const password = req.body.password;

        if (!email || !password) {
            return res
                .status(400)
                .json({ message: "Email and password are required" });
        }

        const lowerCaseEmail = email.toLowerCase();

        // Find user from MongoDB
        const existingUser = await User.findOne({
            email: lowerCaseEmail,
        });

        if (!existingUser) {
            return res.status(400).json({ message: "User does not exist" });
        }

        const isPasswordValid = await bcrypt.compare(
            password,
            existingUser.password
        );

        if (!isPasswordValid) {
            return res.status(401).json({ message: "Invalid credentials" });
        }

        const token = jwt.sign(
            { email: existingUser.email },
            process.env.JWT_SECRET,
            { expiresIn: "1h" }
        );

        return res.status(200).json({
            message: "Login successful",
            token: token
        });

    } catch (error) {
        console.error(error);
        return res.status(500).json({ message: "Internal server error" });
    }
};


const authController = {
    register,
    login,
};

module.exports = authController;
