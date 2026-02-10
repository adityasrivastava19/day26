const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
require('dotenv').config();

const app = express();

app.use(express.json());
app.use(cors());

const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '24h';
const PORT = process.env.PORT || 3000;

const users = [];

const verifyToken = (req, res, next) => {
    try {
        const authHeader = req.headers.authorization;

        if (!authHeader) {
            return res.status(401).json({
                success: false,
                message: 'Access denied. No token provided.'
            });
        }

        const parts = authHeader.split(' ');
        if (parts.length !== 2 || parts[0] !== 'Bearer') {
            return res.status(401).json({
                success: false,
                message: 'Invalid token format. Use: Bearer <token>'
            });
        }

        const token = parts[1];

        const decoded = jwt.verify(token, JWT_SECRET);

        req.user = decoded;
        next();
    } catch (error) {
        if (error.name === 'JsonWebTokenError') {
            return res.status(401).json({
                success: false,
                message: 'Invalid token.'
            });
        }
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({
                success: false,
                message: 'Token expired.'
            });
        }
        return res.status(500).json({
            success: false,
            message: 'Failed to authenticate token.'
        });
    }
};

const checkRole = (...roles) => {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                success: false,
                message: 'Authentication required.'
            });
        }

        if (!roles.includes(req.user.role)) {
            return res.status(403).json({
                success: false,
                message: 'Access denied. Insufficient permissions.'
            });
        }

        next();
    };
};

const checkOwnership = (req, res, next) => {
    const resourceUserId = req.params.userId || req.body.userId;

    if (!req.user) {
        return res.status(401).json({
            success: false,
            message: 'Authentication required.'
        });
    }

    if (req.user.role === 'admin') {
        return next();
    }

    if (req.user.userId !== resourceUserId) {
        return res.status(403).json({
            success: false,
            message: 'Access denied. You can only access your own resources.'
        });
    }

    next();
};

const validateRequest = (requiredFields) => {
    return (req, res, next) => {
        const missingFields = [];

        for (const field of requiredFields) {
            if (!req.body[field]) {
                missingFields.push(field);
            }
        }

        if (missingFields.length > 0) {
            return res.status(400).json({
                success: false,
                message: 'Missing required fields.',
                missingFields
            });
        }

        next();
    };
};

const checkUserStatus = (req, res, next) => {
    if (!req.user) {
        return res.status(401).json({
            success: false,
            message: 'Authentication required.'
        });
    }

    if (req.user.status === 'inactive' || req.user.status === 'banned') {
        return res.status(403).json({
            success: false,
            message: 'Your account is inactive or has been banned.'
        });
    }

    if (req.user.emailVerified === false) {
        return res.status(403).json({
            success: false,
            message: 'Please verify your email address.'
        });
    }

    next();
};

const rateLimiter = new Map();

const rateLimit = (maxRequests = 100, windowMs = 15 * 60 * 1000) => {
    return (req, res, next) => {
        const identifier = req.ip || req.connection.remoteAddress;
        const now = Date.now();

        if (!rateLimiter.has(identifier)) {
            rateLimiter.set(identifier, { count: 1, resetTime: now + windowMs });
            return next();
        }

        const userData = rateLimiter.get(identifier);

        if (now > userData.resetTime) {
            rateLimiter.set(identifier, { count: 1, resetTime: now + windowMs });
            return next();
        }

        if (userData.count >= maxRequests) {
            return res.status(429).json({
                success: false,
                message: 'Too many requests. Please try again later.'
            });
        }

        userData.count++;
        next();
    };
};

const optionalAuth = (req, res, next) => {
    try {
        const authHeader = req.headers.authorization;

        if (!authHeader) {
            return next();
        }

        const parts = authHeader.split(' ');
        if (parts.length === 2 && parts[0] === 'Bearer') {
            const token = parts[1];
            const decoded = jwt.verify(token, JWT_SECRET);
            req.user = decoded;
        }

        next();
    } catch (error) {
        next();
    }
};

app.post('/api/auth/register',
    validateRequest(['username', 'email', 'password']),
    rateLimit(5, 60 * 60 * 1000),
    async (req, res) => {
        try {
            const { username, email, password, role = 'user' } = req.body;

            const existingUser = users.find(u => u.email === email || u.username === username);
            if (existingUser) {
                return res.status(400).json({
                    success: false,
                    message: 'User already exists with this email or username.'
                });
            }

            const hashedPassword = await bcrypt.hash(password, 10);

            const newUser = {
                userId: `user_${Date.now()}`,
                username,
                email,
                password: hashedPassword,
                role: role === 'admin' ? 'user' : role,
                status: 'active',
                emailVerified: false,
                createdAt: new Date().toISOString()
            };

            users.push(newUser);

            const token = jwt.sign(
                {
                    userId: newUser.userId,
                    email: newUser.email,
                    role: newUser.role,
                    status: newUser.status,
                    emailVerified: newUser.emailVerified
                },
                JWT_SECRET,
                { expiresIn: JWT_EXPIRES_IN }
            );

            res.status(201).json({
                success: true,
                message: 'User registered successfully.',
                token,
                user: {
                    userId: newUser.userId,
                    username: newUser.username,
                    email: newUser.email,
                    role: newUser.role
                }
            });
        } catch (error) {
            console.error('Registration error:', error);
            res.status(500).json({
                success: false,
                message: 'Error registering user.'
            });
        }
    }
);

app.post('/api/auth/login',
    validateRequest(['email', 'password']),
    rateLimit(10, 15 * 60 * 1000),
    async (req, res) => {
        try {
            const { email, password } = req.body;

            const user = users.find(u => u.email === email);
            if (!user) {
                return res.status(401).json({
                    success: false,
                    message: 'Invalid email or password.'
                });
            }

            const isValidPassword = await bcrypt.compare(password, user.password);
            if (!isValidPassword) {
                return res.status(401).json({
                    success: false,
                    message: 'Invalid email or password.'
                });
            }

            if (user.status === 'inactive' || user.status === 'banned') {
                return res.status(403).json({
                    success: false,
                    message: 'Your account is inactive or has been banned.'
                });
            }

            const token = jwt.sign(
                {
                    userId: user.userId,
                    email: user.email,
                    role: user.role,
                    status: user.status,
                    emailVerified: user.emailVerified
                },
                JWT_SECRET,
                { expiresIn: JWT_EXPIRES_IN }
            );

            res.json({
                success: true,
                message: 'Login successful.',
                token,
                user: {
                    userId: user.userId,
                    username: user.username,
                    email: user.email,
                    role: user.role
                }
            });
        } catch (error) {
            console.error('Login error:', error);
            res.status(500).json({
                success: false,
                message: 'Error logging in.'
            });
        }
    }
);

app.get('/api/auth/profile', verifyToken, (req, res) => {
    const user = users.find(u => u.userId === req.user.userId);

    if (!user) {
        return res.status(404).json({
            success: false,
            message: 'User not found.'
        });
    }

    res.json({
        success: true,
        user: {
            userId: user.userId,
            username: user.username,
            email: user.email,
            role: user.role,
            status: user.status,
            emailVerified: user.emailVerified,
            createdAt: user.createdAt
        }
    });
});

app.put('/api/auth/profile',
    verifyToken,
    checkUserStatus,
    async (req, res) => {
        try {
            const { username, email } = req.body;
            const userIndex = users.findIndex(u => u.userId === req.user.userId);

            if (userIndex === -1) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found.'
                });
            }

            if (username) users[userIndex].username = username;
            if (email) users[userIndex].email = email;

            res.json({
                success: true,
                message: 'Profile updated successfully.',
                user: {
                    userId: users[userIndex].userId,
                    username: users[userIndex].username,
                    email: users[userIndex].email,
                    role: users[userIndex].role
                }
            });
        } catch (error) {
            console.error('Profile update error:', error);
            res.status(500).json({
                success: false,
                message: 'Error updating profile.'
            });
        }
    }
);

app.post('/api/auth/refresh', verifyToken, (req, res) => {
    try {
        const user = users.find(u => u.userId === req.user.userId);

        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found.'
            });
        }

        const token = jwt.sign(
            {
                userId: user.userId,
                email: user.email,
                role: user.role,
                status: user.status,
                emailVerified: user.emailVerified
            },
            JWT_SECRET,
            { expiresIn: JWT_EXPIRES_IN }
        );

        res.json({
            success: true,
            message: 'Token refreshed successfully.',
            token
        });
    } catch (error) {
        console.error('Token refresh error:', error);
        res.status(500).json({
            success: false,
            message: 'Error refreshing token.'
        });
    }
});

app.get('/api/users',
    verifyToken,
    checkRole('admin'),
    (req, res) => {
        const sanitizedUsers = users.map(u => ({
            userId: u.userId,
            username: u.username,
            email: u.email,
            role: u.role,
            status: u.status,
            createdAt: u.createdAt
        }));

        res.json({
            success: true,
            users: sanitizedUsers
        });
    }
);

app.get('/api/users/:userId',
    verifyToken,
    checkOwnership,
    (req, res) => {
        const user = users.find(u => u.userId === req.params.userId);

        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found.'
            });
        }

        res.json({
            success: true,
            user: {
                userId: user.userId,
                username: user.username,
                email: user.email,
                role: user.role,
                status: user.status,
                createdAt: user.createdAt
            }
        });
    }
);

app.delete('/api/users/:userId',
    verifyToken,
    checkRole('admin'),
    (req, res) => {
        const userIndex = users.findIndex(u => u.userId === req.params.userId);

        if (userIndex === -1) {
            return res.status(404).json({
                success: false,
                message: 'User not found.'
            });
        }

        users.splice(userIndex, 1);

        res.json({
            success: true,
            message: 'User deleted successfully.'
        });
    }
);

app.get('/api/public', optionalAuth, (req, res) => {
    res.json({
        success: true,
        message: 'This is a public route.',
        authenticated: !!req.user,
        user: req.user ? { username: req.user.email } : null
    });
});

app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: 'Route not found.'
    });
});

app.use((err, req, res, next) => {
    console.error('Error:', err);
    res.status(err.status || 500).json({
        success: false,
        message: err.message || 'Internal server error.'
    });
});

app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
    console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
    console.log('\nAvailable endpoints:');
    console.log('POST   /api/auth/register  - Register new user');
    console.log('POST   /api/auth/login     - Login user');
    console.log('GET    /api/auth/profile   - Get user profile (protected)');
    console.log('PUT    /api/auth/profile   - Update profile (protected)');
    console.log('POST   /api/auth/refresh   - Refresh token (protected)');
    console.log('GET    /api/users          - Get all users (admin only)');
    console.log('GET    /api/users/:userId  - Get user by ID (admin/owner)');
    console.log('DELETE /api/users/:userId  - Delete user (admin only)');
    console.log('GET    /api/public         - Public route (optional auth)');
});

module.exports = app;
