# JWT Authentication Server

A comprehensive Node.js/Express authentication server with JWT-based authentication, role-based access control, and multiple security middlewares.

## 🚀 Features

- **JWT Authentication** - Secure token-based authentication
- **Role-Based Access Control (RBAC)** - Admin and user role management
- **Password Hashing** - bcrypt password encryption
- **Request Validation** - Automatic validation of required fields
- **Rate Limiting** - Protection against brute force attacks
- **Ownership Verification** - Users can only access their own resources
- **User Status Management** - Active/inactive/banned account handling
- **Optional Authentication** - Flexible routes with optional auth
- **Token Refresh** - Extend user sessions securely

## 📋 Prerequisites

- Node.js (v14 or higher)
- npm or yarn

## 🔧 Installation

1. **Clone or navigate to the project directory**

```bash
cd "c:\Users\adity\OneDrive\Desktop\ram\web\week 6\auth"
```

2. **Initialize npm (if not already done)**

```bash
npm init -y
```

3. **Install dependencies**

```bash
npm install express jsonwebtoken bcryptjs cors dotenv
```

4. **Install development dependencies (optional)**

```bash
npm install --save-dev nodemon
```

## ⚙️ Configuration

Create a `.env` file in the root directory:

```env
# Server Configuration
PORT=3000
NODE_ENV=development

# JWT Configuration
JWT_SECRET=your-super-secret-key-change-this-in-production
JWT_EXPIRES_IN=24h
```

> **⚠️ IMPORTANT**: Change the `JWT_SECRET` to a strong, random string in production!

## 🏃 Running the Server

### Development Mode (with nodemon)

Add this to your `package.json` scripts:

```json
{
  "scripts": {
    "start": "node server.js",
    "dev": "nodemon server.js"
  }
}
```

Then run:

```bash
npm run dev
```

### Production Mode

```bash
npm start
```

The server will start on `http://localhost:3000` (or your configured PORT).

## 📚 API Documentation

### Authentication Endpoints

#### Register New User

```http
POST /api/auth/register
Content-Type: application/json

{
  "username": "john_doe",
  "email": "john@example.com",
  "password": "securePassword123"
}
```

**Response:**
```json
{
  "success": true,
  "message": "User registered successfully.",
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "user": {
    "userId": "user_1234567890",
    "username": "john_doe",
    "email": "john@example.com",
    "role": "user"
  }
}
```

#### Login User

```http
POST /api/auth/login
Content-Type: application/json

{
  "email": "john@example.com",
  "password": "securePassword123"
}
```

**Response:**
```json
{
  "success": true,
  "message": "Login successful.",
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "user": {
    "userId": "user_1234567890",
    "username": "john_doe",
    "email": "john@example.com",
    "role": "user"
  }
}
```

#### Get User Profile

```http
GET /api/auth/profile
Authorization: Bearer <your-jwt-token>
```

**Response:**
```json
{
  "success": true,
  "user": {
    "userId": "user_1234567890",
    "username": "john_doe",
    "email": "john@example.com",
    "role": "user",
    "status": "active",
    "emailVerified": false,
    "createdAt": "2026-02-11T00:00:00.000Z"
  }
}
```

#### Update User Profile

```http
PUT /api/auth/profile
Authorization: Bearer <your-jwt-token>
Content-Type: application/json

{
  "username": "new_username",
  "email": "newemail@example.com"
}
```

#### Refresh Token

```http
POST /api/auth/refresh
Authorization: Bearer <your-jwt-token>
```

**Response:**
```json
{
  "success": true,
  "message": "Token refreshed successfully.",
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

### User Management Endpoints

#### Get All Users (Admin Only)

```http
GET /api/users
Authorization: Bearer <admin-jwt-token>
```

#### Get User by ID (Admin or Owner)

```http
GET /api/users/:userId
Authorization: Bearer <your-jwt-token>
```

#### Delete User (Admin Only)

```http
DELETE /api/users/:userId
Authorization: Bearer <admin-jwt-token>
```

### Public Endpoints

#### Public Route with Optional Auth

```http
GET /api/public
Authorization: Bearer <your-jwt-token> (optional)
```

## 🛡️ Middleware Documentation

### 1. `verifyToken`

Validates JWT token from the Authorization header.

```javascript
app.get('/protected-route', verifyToken, (req, res) => {
  // req.user contains decoded token data
  res.json({ message: 'Protected data', user: req.user });
});
```

### 2. `checkRole(...roles)`

Restricts access to specific user roles.

```javascript
app.get('/admin-only', verifyToken, checkRole('admin'), (req, res) => {
  res.json({ message: 'Admin area' });
});

app.get('/multi-role', verifyToken, checkRole('admin', 'moderator'), (req, res) => {
  res.json({ message: 'Admin or Moderator area' });
});
```

### 3. `checkOwnership`

Ensures users can only access their own resources (admins bypass this).

```javascript
app.get('/users/:userId/profile', verifyToken, checkOwnership, (req, res) => {
  res.json({ message: 'User profile' });
});
```

### 4. `validateRequest(fields)`

Validates required fields in the request body.

```javascript
app.post('/create', validateRequest(['title', 'description']), (req, res) => {
  res.json({ message: 'Data validated' });
});
```

### 5. `checkUserStatus`

Verifies the user's account is active and verified.

```javascript
app.post('/action', verifyToken, checkUserStatus, (req, res) => {
  res.json({ message: 'Action performed' });
});
```

### 6. `rateLimit(maxRequests, windowMs)`

Limits the number of requests from the same IP.

```javascript
app.post('/sensitive', rateLimit(5, 60000), (req, res) => {
  // Max 5 requests per minute
  res.json({ message: 'Rate limited endpoint' });
});
```

### 7. `optionalAuth`

Attaches user data if a valid token is provided, but doesn't fail if missing.

```javascript
app.get('/content', optionalAuth, (req, res) => {
  if (req.user) {
    res.json({ message: 'Personalized content', user: req.user });
  } else {
    res.json({ message: 'Generic content' });
  }
});
```

## 🧪 Testing with cURL

### Register a User

```bash
curl -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"testuser\",\"email\":\"test@example.com\",\"password\":\"password123\"}"
```

### Login

```bash
curl -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"test@example.com\",\"password\":\"password123\"}"
```

### Access Protected Route

```bash
curl -X GET http://localhost:3000/api/auth/profile \
  -H "Authorization: Bearer YOUR_JWT_TOKEN_HERE"
```

## 🧪 Testing with Postman

1. **Import Collection**: Create a new collection in Postman
2. **Set Environment Variables**:
   - `base_url`: `http://localhost:3000`
   - `token`: (will be set after login)
3. **Create Requests**:
   - Configure each endpoint with the appropriate method, URL, headers, and body
   - Use `{{base_url}}` and `{{token}}` variables

## 🔐 Security Best Practices

1. **Environment Variables**: Never commit `.env` file to version control
2. **JWT Secret**: Use a strong, random secret key (at least 64 characters)
3. **Password Policy**: Implement password strength requirements
4. **HTTPS**: Always use HTTPS in production
5. **Rate Limiting**: Adjust rate limits based on your needs
6. **Database**: Replace in-memory `users` array with a proper database
7. **Input Validation**: Add more robust validation (e.g., email format, password strength)
8. **CORS**: Configure CORS properly for your frontend domain
9. **Logging**: Implement proper logging for security events
10. **Token Expiration**: Set appropriate token expiration times

## 📦 Database Integration

The current implementation uses an in-memory array for storing users. For production, integrate with a database:

### MongoDB Example

```bash
npm install mongoose
```

```javascript
const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user' },
  status: { type: String, default: 'active' },
  emailVerified: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
```

### PostgreSQL Example

```bash
npm install pg sequelize
```

## 🚧 Future Enhancements

- [ ] Email verification system
- [ ] Password reset functionality
- [ ] OAuth integration (Google, GitHub, etc.)
- [ ] Two-factor authentication (2FA)
- [ ] Session management
- [ ] Refresh token rotation
- [ ] Account lockout after failed attempts
- [ ] User profile image upload
- [ ] Activity logging
- [ ] Admin dashboard

## 📝 Project Structure

```
auth/
├── server.js          # Main server file with routes and middlewares
├── .env              # Environment variables (create this)
├── .env.example      # Example environment file
├── package.json      # Dependencies
└── README.md         # This file
```

## ⚠️ Common Issues

### Issue: "JWT_SECRET is not defined"
**Solution**: Create a `.env` file with `JWT_SECRET` variable

### Issue: "Port 3000 is already in use"
**Solution**: Change the `PORT` in `.env` or kill the process using port 3000

### Issue: "Cannot find module 'express'"
**Solution**: Run `npm install` to install all dependencies

### Issue: Token expired
**Solution**: Request a new token using the `/api/auth/refresh` endpoint or login again

## 📄 License

This project is open source and available for educational purposes.

## 👨‍💻 Author

Created for the 100 Days 100 Projects challenge - Week 6: Authentication

## 📧 Support

For issues or questions, please create an issue in the repository.

---

**Happy Coding! 🚀**
