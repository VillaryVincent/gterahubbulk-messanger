// ============================================
// BACKEND API (Node.js/Express)
// ============================================
// Install: npm install express cors dotenv bcryptjs jsonwebtoken mongoose axios

// server.js
const express = require('express');
const cors = require('cors');
require('dotenv').config();
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const axios = require('axios');

const app = express();

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB Connection
mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/bulkmessenger')
  .catch(err => console.log('MongoDB connection error:', err));

// ============ SCHEMAS ============
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  phone: String,
  balance: { type: Number, default: 0 },
  emailsUsed: { type: Number, default: 0 },
  smsUsed: { type: Number, default: 0 },
  plan: { type: String, default: 'Basic' },
  createdAt: { type: Date, default: Date.now },
  isAdmin: { type: Boolean, default: false }
});

const paymentSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  amount: Number,
  status: { type: String, enum: ['pending', 'completed', 'failed'], default: 'pending' },
  reference: String,
  paymentMethod: String,
  createdAt: { type: Date, default: Date.now }
});

const campaignSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  type: { type: String, enum: ['email', 'sms'] },
  recipientCount: Number,
  status: { type: String, default: 'sent' },
  opens: { type: Number, default: 0 },
  clicks: { type: Number, default: 0 },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Payment = mongoose.model('Payment', paymentSchema);
const Campaign = mongoose.model('Campaign', campaignSchema);

// ============ MIDDLEWARE ============
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });

  jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key', (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

const isAdmin = (req, res, next) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: 'Admin access required' });
  next();
};

// ============ AUTH ROUTES ============
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    
    const user = new User({
      name,
      email,
      password: hashedPassword
    });
    
    await user.save();
    const token = jwt.sign({ id: user._id, email: user.email, isAdmin: user.isAdmin }, process.env.JWT_SECRET || 'your-secret-key');
    
    res.status(201).json({ token, user: { id: user._id, name, email } });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    
    if (!user) return res.status(400).json({ error: 'User not found' });
    
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) return res.status(400).json({ error: 'Invalid password' });
    
    const token = jwt.sign({ id: user._id, email: user.email, isAdmin: user.isAdmin }, process.env.JWT_SECRET || 'your-secret-key');
    
    res.json({ token, user: { id: user._id, name: user.name, email, isAdmin: user.isAdmin } });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ USER ROUTES ============
app.get('/api/user/dashboard', authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    const campaigns = await Campaign.find({ userId: req.user.id });
    const payments = await Payment.find({ userId: req.user.id }).sort({ createdAt: -1 });
    
    res.json({
      user,
      campaigns,
      payments,
      stats: {
        totalCampaigns: campaigns.length,
        totalSpent: payments.filter(p => p.status === 'completed').reduce((sum, p) => sum + p.amount, 0)
      }
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/user/profile', authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/user/profile', authenticateToken, async (req, res) => {
  try {
    const { name, phone } = req.body;
    const user = await User.findByIdAndUpdate(req.user.id, { name, phone }, { new: true });
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ PAYMENT ROUTES ============
app.post('/api/payments/initialize', authenticateToken, async (req, res) => {
  try {
    const { amount, plan } = req.body;
    const user = await User.findById(req.user.id);
    
    const paystackPayload = {
      email: user.email,
      amount: amount * 100,
      metadata: {
        userId: req.user.id,
        plan: plan,
        name: user.name
      }
    };
    
    const response = await axios.post('https://api.paystack.co/transaction/initialize', paystackPayload, {
      headers: {
        Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
        'Content-Type': 'application/json'
      }
    });
    
    const payment = new Payment({
      userId: req.user.id,
      amount,
      status: 'pending',
      reference: response.data.data.reference,
      paymentMethod: 'paystack'
    });
    
    await payment.save();
    
    res.json({
      authorizationUrl: response.data.data.authorization_url,
      reference: response.data.data.reference
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/payments/verify', authenticateToken, async (req, res) => {
  try {
    const { reference } = req.body;
    
    const response = await axios.get(`https://api.paystack.co/transaction/verify/${reference}`, {
      headers: {
        Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`
      }
    });
    
    if (response.data.data.status === 'success') {
      const payment = await Payment.findOne({ reference });
      payment.status = 'completed';
      await payment.save();
      
      const planCredits = { Basic: 5000, Pro: 50000, Enterprise: 999999 };
      const emailCredits = planCredits[response.data.data.metadata.plan] || 5000;
      
      await User.findByIdAndUpdate(req.user.id, {
        $inc: { balance: emailCredits, emailsUsed: 0 }
      });
      
      res.json({ success: true, message: 'Payment verified' });
    } else {
      payment.status = 'failed';
      await payment.save();
      res.status(400).json({ error: 'Payment verification failed' });
    }
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/payments/history', authenticateToken, async (req, res) => {
  try {
    const payments = await Payment.find({ userId: req.user.id }).sort({ createdAt: -1 });
    res.json(payments);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ ADMIN ROUTES ============
app.get('/api/admin/users', authenticateToken, isAdmin, async (req, res) => {
  try {
    const users = await User.find().select('-password');
    res.json(users);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/admin/user/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    const user = await User.findById(req.params.id).select('-password');
    const campaigns = await Campaign.find({ userId: req.params.id });
    const payments = await Payment.find({ userId: req.params.id });
    
    res.json({ user, campaigns, payments });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/admin/user/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { balance, plan } = req.body;
    const user = await User.findByIdAndUpdate(req.params.id, { balance, plan }, { new: true });
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/admin/user/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    await User.findByIdAndDelete(req.params.id);
    await Campaign.deleteMany({ userId: req.params.id });
    await Payment.deleteMany({ userId: req.params.id });
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/admin/stats', authenticateToken, isAdmin, async (req, res) => {
  try {
    const totalUsers = await User.countDocuments();
    const totalRevenue = await Payment.aggregate([
      { $match: { status: 'completed' } },
      { $group: { _id: null, total: { $sum: '$amount' } } }
    ]);
    
    const recentPayments = await Payment.find({ status: 'completed' }).sort({ createdAt: -1 }).limit(10);
    
    res.json({
      totalUsers,
      totalRevenue: totalRevenue[0]?.total || 0,
      recentPayments
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ CAMPAIGN ROUTES ============
app.post('/api/campaigns/send', authenticateToken, async (req, res) => {
  try {
    const { type, recipientCount } = req.body;
    const user = await User.findById(req.user.id);
    
    if (user.balance < recipientCount) {
      return res.status(400).json({ error: 'Insufficient balance' });
    }
    
    const campaign = new Campaign({
      userId: req.user.id,
      type,
      recipientCount,
      status: 'sent'
    });
    
    await campaign.save();
    await User.findByIdAndUpdate(req.user.id, {
      $inc: { balance: -recipientCount }
    });
    
    res.json({ success: true, campaignId: campaign._id });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/campaigns', authenticateToken, async (req, res) => {
  try {
    const campaigns = await Campaign.find({ userId: req.user.id }).sort({ createdAt: -1 });
    res.json(campaigns);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ START SERVER ============
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));


// ============================================
// .env FILE
// ============================================
MONGO_URI=mongodb://localhost:27017/bulkmessenger
JWT_SECRET=your-super-secret-jwt-key-change-this
PAYSTACK_SECRET_KEY=sk_test_your_paystack_secret_key
PAYSTACK_PUBLIC_KEY=pk_test_your_paystack_public_key
PORT=5000


// ============================================
// FRONTEND - index.html (Updated)
// ============================================
// This replaces your entire HTML file. Save as index.html

&lt;!DOCTYPE html&gt;
&lt;html lang="en"&gt;
&lt;head&gt;
  &lt;meta charset="UTF-8"&gt;
  &lt;meta name="viewport" content="width=device-width, initial-scale=1.0"&gt;
  &lt;title&gt;GTERA HUB BulkMessenger&lt;/title&gt;
  &lt;link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css"&gt;
  &lt;link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet"&gt;
  &lt;style&gt;
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: 'Inter', sans-serif; line-height: 1.6; color: #333; }
    .container { max-width: 1200px; margin: 0 auto; padding: 0 20px; }
    
    /* Navbar */
    .navbar {
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      color: white;
      padding: 1rem 0;
      position: sticky;
      top: 0;
      z-index: 1000;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.1);
    }
    
    .nav-wrapper {
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    
    .logo {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 1.3rem;
      font-weight: 700;
      cursor: pointer;
    }
    
    .nav-menu {
      display: flex;
      list-style: none;
      gap: 2rem;
    }
    
    .nav-link {
      color: white;
      text-decoration: none;
      transition: all 0.3s;
      font-weight: 500;
    }
    
    .nav-link:hover { opacity: 0.8; }
    
    .nav-buttons {
      display: flex;
      gap: 1rem;
    }
    
    .btn-nav {
      padding: 0.6rem 1.5rem;
      border-radius: 5px;
      text-decoration: none;
      font-weight: 600;
      border: 2px solid white;
      cursor: pointer;
      background: none;
      color: white;
      transition: all 0.3s;
    }
    
    .btn-nav.login { color: white; }
    .btn-nav.login:hover { background: white; color: #667eea; }
    .btn-nav.signup { background: white; color: #667eea; }
    .btn-nav.signup:hover { transform: translateY(-2px); }
    
    .user-menu {
      display: flex;
      align-items: center;
      gap: 1rem;
      color: white;
    }
    
    .hamburger {
      display: none;
      flex-direction: column;
      cursor: pointer;
      background: none;
      border: none;
    }
    
    .hamburger span {
      width: 25px;
      height: 3px;
      background: white;
      margin: 5px 0;
      transition: all 0.3s;
    }
    
    /* Modal */
    .modal {
      display: none;
      position: fixed;
      z-index: 2000;
      left: 0;
      top: 0;
      width: 100%;
      height: 100%;
      background-color: rgba(0, 0, 0, 0.6);
    }
    
    .modal.active {
      display: flex;
      align-items: center;
      justify-content: center;
    }
    
    .modal-content {
      background: white;
      padding: 3rem;
      border-radius: 15px;
      width: 90%;
      max-width: 450px;
      box-shadow: 0 10px 40px rgba(0, 0, 0, 0.3);
      animation: slideUp 0.3s ease;
    }
    
    @keyframes slideUp {
      from { opacity: 0; transform: translateY(30px); }
      to { opacity: 1; transform: translateY(0); }
    }
    
    .close-modal {
      position: absolute;
      right: 20px;
      top: 20px;
      font-size: 2rem;
      cursor: pointer;
      background: none;
      border: none;
      color: #999;
    }
    
    .form-group {
      margin-bottom: 1.5rem;
    }
    
    .form-group label {
      display: block;
      margin-bottom: 0.5rem;
      font-weight: 600;
    }
    
    .form-group input {
      width: 100%;
      padding: 0.9rem;
      border: 2px solid #e9ecef;
      border-radius: 8px;
      font-size: 1rem;
      transition: all 0.3s;
    }
    
    .form-group input:focus {
      outline: none;
      border-color: #667eea;
    }
    
    .modal-btn {
      width: 100%;
      padding: 1rem;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      color: white;
      border: none;
      border-radius: 8px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.3s;
      margin-top: 1rem;
    }
    
    .modal-btn:hover {
      transform: translateY(-2px);
      box-shadow: 0 10px 20px rgba(102, 126, 234, 0.3);
    }
    
    /* Dashboard */
    .dashboard {
      display: none;
      padding: 2rem 0;
    }
    
    .dashboard.active {
      display: block;
    }
    
    .dashboard-header {
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      color: white;
      padding: 2rem;
      border-radius: 10px;
      margin-bottom: 2rem;
    }
    
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 2rem;
      margin-bottom: 2rem;
    }
    
    .stat-card {
      background: white;
      padding: 2rem;
      border-radius: 10px;
      box-shadow: 0 5px 15px rgba(0, 0, 0, 0.08);
      border-left: 4px solid #667eea;
    }
    
    .stat-value {
      font-size: 2rem;
      font-weight: 800;
      color: #667eea;
      margin: 0.5rem 0;
    }
    
    .stat-label {
      color: #666;
      font-size: 0.9rem;
    }
    
    .table-container {
      background: white;
      border-radius: 10px;
      overflow-x: auto;
      box-shadow: 0 5px 15px rgba(0, 0, 0, 0.08);
    }
    
    table {
      width: 100%;
      border-collapse: collapse;
    }
    
    th {
      background: #f8f9fa;
      padding: 1rem;
      text-align: left;
      font-weight: 600;
      border-bottom: 2px solid #e9ecef;
    }
    
    td {
      padding: 1rem;
      border-bottom: 1px solid #e9ecef;
    }
    
    tr:hover {
      background: #f8f9fa;
    }
    
    .btn-action {
      padding: 0.5rem 1rem;
      background: #667eea;
      color: white;
      border: none;
      border-radius: 5px;
      cursor: pointer;
      transition: all 0.3s;
      margin-right: 0.5rem;
    }
    
    .btn-action:hover {
      background: #764ba2;
    }
    
    .btn-action.danger {
      background: #dc3545;
    }
    
    .btn-action.danger:hover {
      background: #c82333;
    }
    
    .alert {
      padding: 1rem;
      border-radius: 8px;
      margin-bottom: 1rem;
    }
    
    .alert.success {
      background: #d4edda;
      color: #155724;
      border: 1px solid #c3e6cb;
    }
    
    .alert.error {
      background: #f8d7da;
      color: #721c24;
      border: 1px solid #f5c6cb;
    }
    
    /* Hero */
    .hero {
      position: relative;
      height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      color: white;
      background: linear-gradient(135deg, rgba(102, 126, 234, 0.9) 0%, rgba(118, 75, 162, 0.9) 100%);
    }
    
    .hero-content {
      text-align: center;
      animation: fadeInUp 0.8s ease;
    }
    
    @keyframes fadeInUp {
      from { opacity: 0; transform: translateY(30px); }
      to { opacity: 1; transform: translateY(0); }
    }
    
    .hero-title {
      font-size: 3.5rem;
      font-weight: 800;
      margin-bottom: 1rem;
    }
    
    .hero-subtitle {
      font-size: 1.3rem;
      margin-bottom: 2rem;
      opacity: 0.95;
      max-width: 600px;
      margin-left: auto;
      margin-right: auto;
    }
    
    .btn-primary {
      display: inline-block;
      padding: 1rem 2rem;
      background: white;
      color: #667eea;
      border: none;
      border-radius: 5px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      transition: all 0.3s;
    }
    
    .btn-primary:hover {
      transform: translateY(-3px);
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.2);
    }
    
    /* Responsive */
    @media (max-width: 768px) {
      .hamburger { display: flex; }
      .nav-menu { display: none; position: fixed; left: -100%; top: 70px; flex-direction: column; background: #667eea; width: 100%; padding: 2rem 0; transition: 0.3s; }
      .nav-menu.active { left: 0; }
      .nav-buttons { display: none; }
      .hero-title { font-size: 2rem; }
      .hero-subtitle { font-size: 1rem; }
      .stats-grid { grid-template-columns: 1fr; }
      table { font-size: 0.9rem; }
      th, td { padding: 0.7rem; }
    }
  &lt;/style&gt;
&lt;/head&gt;

&lt;body&gt;
  &lt;!-- Navigation --&gt;
  &lt;nav class="navbar" id="navbar"&gt;
    &lt;div class="container"&gt;
      &lt;div class="nav-wrapper"&gt;
        &lt;div class="logo" onclick="navigateTo('home')"&gt;
          &lt;i class="fas fa-paper-plane"&gt;&lt;/i&gt;
          &lt;span&gt;BulkMessenger&lt;/span&gt;
        &lt;/div&gt;

        &lt;ul class="nav-menu" id="navMenu"&gt;
          &lt;li&gt;&lt;a href="#" class="nav-link" onclick="navigateTo('home')"&gt;Home&lt;/a&gt;&lt;/li&gt;
          &lt;li&gt;&lt;a href="#" class="nav-link" onclick="navigateTo('features')"&gt;Features&lt;/a&gt;&lt;/li&gt;
          &lt;li&gt;&lt;a href="#" class="nav-link" onclick="navigateTo('pricing')"&gt;Pricing&lt;/a&gt;&lt;/li&gt;
        &lt;/ul&gt;

        &lt;div class="nav-buttons" id="navButtons"&gt;
          &lt;button class="btn-nav login" onclick="openLoginModal()"&gt;Login&lt;/button&gt;
          &lt;button class="btn-nav signup" onclick="openSignupModal()"&gt;Sign Up&lt;/button&gt;
        &lt;/div&gt;

        &lt;div class="user-menu" id="userMenu" style="display: none;"&gt;
          &lt;span id="userName"&gt;&lt;/span&gt;
          &lt;button class="btn-nav" onclick="logout()"&gt;Logout&lt;/button&gt;
        &lt;/div&gt;

        &lt;button class="hamburger" id="hamburger"&gt;
          &lt;span&gt;&lt;/span&gt;
          &lt;span&gt;&lt;/span&gt;
          &lt;span&gt;&lt;/span&gt;
        &lt;/button&gt;
      &lt;/div&gt;
    &lt;/div&gt;
  &lt;/nav&gt;

  &lt;!-- Login Modal --&gt;
  &lt;div id="loginModal" class="modal"&gt;
    &lt;div class="modal-content"&gt;
      &lt;button class="close-modal" onclick="closeLoginModal()"&gt;&times;&lt;/button&gt;
      &lt;h2 style="margin-bottom: 1.5rem;"&gt;Login&lt;/h2&gt;
      &lt;form id="loginForm" onsubmit="handleLogin(event)"&gt;
        &lt;div class="form-group"&gt;
          &lt;label&gt;Email&lt;/label&gt;
          &lt;input type="email" id="loginEmail" required&gt;
        &lt;/div&gt;
        &lt;div class="form-group"&gt;
          &lt;label&gt;Password&lt;/label&gt;
          &lt;input type="password" id="loginPassword" required&gt;
        &lt;/div&gt;
        &lt;button type="submit" class="modal-btn"&gt;Create Account&lt;/button&gt;
      &lt;/form&gt;
      &lt;p style="text-align: center; margin-top: 1rem;"&gt;Already have an account? &lt;a href="#" onclick="switchToLogin()" style="color: #667eea; text-decoration: none;"&gt;Login&lt;/a&gt;&lt;/p&gt;
    &lt;/div&gt;
  &lt;/div&gt;

  &lt;!-- Payment Modal --&gt;
  &lt;div id="paymentModal" class="modal"&gt;
    &lt;div class="modal-content"&gt;
      &lt;button class="close-modal" onclick="closePaymentModal()"&gt;&times;&lt;/button&gt;
      &lt;h2 style="margin-bottom: 1.5rem;"&gt;Make Payment&lt;/h2&gt;
      &lt;form id="paymentForm" onsubmit="handlePayment(event)"&gt;
        &lt;div class="form-group"&gt;
          &lt;label&gt;Select Plan&lt;/label&gt;
          &lt;select id="planSelect" style="width: 100%; padding: 0.9rem; border: 2px solid #e9ecef; border-radius: 8px;"&gt;
            &lt;option value="Basic"&gt;Basic - ₦45,000&lt;/option&gt;
            &lt;option value="Pro"&gt;Pro - ₦65,000&lt;/option&gt;
            &lt;option value="Enterprise"&gt;Enterprise - ₦150,000&lt;/option&gt;
          &lt;/select&gt;
        &lt;/div&gt;
        &lt;button type="submit" class="modal-btn"&gt;Proceed to Paystack&lt;/button&gt;
      &lt;/form&gt;
    &lt;/div&gt;
  &lt;/div&gt;

  &lt;!-- Home Page --&gt;
  &lt;div id="home" class="page active"&gt;
    &lt;section class="hero"&gt;
      &lt;div class="container"&gt;
        &lt;div class="hero-content"&gt;
          &lt;h1 class="hero-title"&gt;Send Bulk Emails &amp; SMS Effortlessly&lt;/h1&gt;
          &lt;p class="hero-subtitle"&gt;Reach thousands of customers instantly with our powerful marketing automation platform&lt;/p&gt;
          &lt;button class="btn-primary" onclick="openSignupModal()"&gt;Get Started for Free&lt;/button&gt;
        &lt;/div&gt;
      &lt;/div&gt;
    &lt;/section&gt;
  &lt;/div&gt;

  &lt;!-- Dashboard --&gt;
  &lt;div id="dashboard" class="page"&gt;
    &lt;div class="container" style="padding: 2rem 0;"&gt;
      &lt;div id="alertContainer"&gt;&lt;/div&gt;

      &lt;!-- User Dashboard --&gt;
      &lt;div id="userDashboard" style="display: none;"&gt;
        &lt;div class="dashboard-header"&gt;
          &lt;h1&gt;Welcome, &lt;span id="dashUserName"&gt;&lt;/span&gt;!&lt;/h1&gt;
          &lt;p&gt;Track your campaigns and manage your account&lt;/p&gt;
        &lt;/div&gt;

        &lt;div class="stats-grid"&gt;
          &lt;div class="stat-card"&gt;
            &lt;i class="fas fa-envelope" style="font-size: 2rem; color: #667eea;"&gt;&lt;/i&gt;
            &lt;div class="stat-label"&gt;Account Balance&lt;/div&gt;
            &lt;div class="stat-value"&gt;&lt;span id="userBalance"&gt;0&lt;/span&gt; credits&lt;/div&gt;
          &lt;/div&gt;

          &lt;div class="stat-card"&gt;
            &lt;i class="fas fa-chart-line" style="font-size: 2rem; color: #667eea;"&gt;&lt;/i&gt;
            &lt;div class="stat-label"&gt;Total Campaigns&lt;/div&gt;
            &lt;div class="stat-value"&gt;&lt;span id="totalCampaigns"&gt;0&lt;/span&gt;&lt;/div&gt;
          &lt;/div&gt;

          &lt;div class="stat-card"&gt;
            &lt;i class="fas fa-dollar-sign" style="font-size: 2rem; color: #667eea;"&gt;&lt;/i&gt;
            &lt;div class="stat-label"&gt;Total Spent&lt;/div&gt;
            &lt;div class="stat-value"&gt;₦&lt;span id="totalSpent"&gt;0&lt;/span&gt;&lt;/div&gt;
          &lt;/div&gt;

          &lt;div class="stat-card"&gt;
            &lt;i class="fas fa-clock" style="font-size: 2rem; color: #667eea;"&gt;&lt;/i&gt;
            &lt;div class="stat-label"&gt;Current Plan&lt;/div&gt;
            &lt;div class="stat-value"&gt;&lt;span id="currentPlan"&gt;Basic&lt;/span&gt;&lt;/div&gt;
          &lt;/div&gt;
        &lt;/div&gt;

        &lt;h2 style="margin: 2rem 0 1rem;"&gt;Payment History&lt;/h2&gt;
        &lt;button class="btn-action" onclick="openPaymentModal()" style="margin-bottom: 1rem;"&gt;&lt;i class="fas fa-plus"&gt;&lt;/i&gt; Add Credits&lt;/button&gt;
        &lt;div class="table-container"&gt;
          &lt;table&gt;
            &lt;thead&gt;
              &lt;tr&gt;
                &lt;th&gt;Date&lt;/th&gt;
                &lt;th&gt;Amount&lt;/th&gt;
                &lt;th&gt;Status&lt;/th&gt;
                &lt;th&gt;Reference&lt;/th&gt;
              &lt;/tr&gt;
            &lt;/thead&gt;
            &lt;tbody id="paymentHistoryTable"&gt;
              &lt;tr&gt;&lt;td colspan="4" style="text-align: center; color: #999;"&gt;No payments yet&lt;/td&gt;&lt;/tr&gt;
            &lt;/tbody&gt;
          &lt;/table&gt;
        &lt;/div&gt;

        &lt;h2 style="margin: 2rem 0 1rem;"&gt;Recent Campaigns&lt;/h2&gt;
        &lt;div class="table-container"&gt;
          &lt;table&gt;
            &lt;thead&gt;
              &lt;tr&gt;
                &lt;th&gt;Type&lt;/th&gt;
                &lt;th&gt;Recipients&lt;/th&gt;
                &lt;th&gt;Status&lt;/th&gt;
                &lt;th&gt;Date&lt;/th&gt;
              &lt;/tr&gt;
            &lt;/thead&gt;
            &lt;tbody id="campaignsTable"&gt;
              &lt;tr&gt;&lt;td colspan="4" style="text-align: center; color: #999;"&gt;No campaigns yet&lt;/td&gt;&lt;/tr&gt;
            &lt;/tbody&gt;
          &lt;/table&gt;
        &lt;/div&gt;
      &lt;/div&gt;

      &lt;!-- Admin Dashboard --&gt;
      &lt;div id="adminDashboard" style="display: none;"&gt;
        &lt;div class="dashboard-header"&gt;
          &lt;h1&gt;Admin Dashboard&lt;/h1&gt;
          &lt;p&gt;Manage users and monitor platform metrics&lt;/p&gt;
        &lt;/div&gt;

        &lt;div class="stats-grid"&gt;
          &lt;div class="stat-card"&gt;
            &lt;i class="fas fa-users" style="font-size: 2rem; color: #667eea;"&gt;&lt;/i&gt;
            &lt;div class="stat-label"&gt;Total Users&lt;/div&gt;
            &lt;div class="stat-value"&gt;&lt;span id="adminTotalUsers"&gt;0&lt;/span&gt;&lt;/div&gt;
          &lt;/div&gt;

          &lt;div class="stat-card"&gt;
            &lt;i class="fas fa-money-bill-wave" style="font-size: 2rem; color: #667eea;"&gt;&lt;/i&gt;
            &lt;div class="stat-label"&gt;Total Revenue&lt;/div&gt;
            &lt;div class="stat-value"&gt;₦&lt;span id="adminTotalRevenue"&gt;0&lt;/span&gt;&lt;/div&gt;
          &lt;/div&gt;
        &lt;/div&gt;

        &lt;h2 style="margin: 2rem 0 1rem;"&gt;Manage Users&lt;/h2&gt;
        &lt;div class="table-container"&gt;
          &lt;table&gt;
            &lt;thead&gt;
              &lt;tr&gt;
                &lt;th&gt;Name&lt;/th&gt;
                &lt;th&gt;Email&lt;/th&gt;
                &lt;th&gt;Balance&lt;/th&gt;
                &lt;th&gt;Plan&lt;/th&gt;
                &lt;th&gt;Actions&lt;/th&gt;
              &lt;/tr&gt;
            &lt;/thead&gt;
            &lt;tbody id="adminUsersTable"&gt;
              &lt;tr&gt;&lt;td colspan="5" style="text-align: center; color: #999;"&gt;Loading...&lt;/td&gt;&lt;/tr&gt;
            &lt;/tbody&gt;
          &lt;/table&gt;
        &lt;/div&gt;

        &lt;h2 style="margin: 2rem 0 1rem;"&gt;Recent Payments&lt;/h2&gt;
        &lt;div class="table-container"&gt;
          &lt;table&gt;
            &lt;thead&gt;
              &lt;tr&gt;
                &lt;th&gt;User&lt;/th&gt;
                &lt;th&gt;Amount&lt;/th&gt;
                &lt;th&gt;Status&lt;/th&gt;
                &lt;th&gt;Date&lt;/th&gt;
              &lt;/tr&gt;
            &lt;/thead&gt;
            &lt;tbody id="adminPaymentsTable"&gt;
              &lt;tr&gt;&lt;td colspan="4" style="text-align: center; color: #999;"&gt;Loading...&lt;/td&gt;&lt;/tr&gt;
            &lt;/tbody&gt;
          &lt;/table&gt;
        &lt;/div&gt;
      &lt;/div&gt;
    &lt;/div&gt;
  &lt;/div&gt;

  &lt;!-- Pricing Page --&gt;
  &lt;div id="pricing" class="page"&gt;
    &lt;div class="container" style="padding: 4rem 0;"&gt;
      &lt;h1 style="text-align: center; font-size: 2.5rem; margin-bottom: 3rem;"&gt;Choose Your Plan&lt;/h1&gt;
      &lt;div class="stats-grid"&gt;
        &lt;div class="stat-card" style="text-align: center; border-left: none; border-top: 4px solid #667eea;"&gt;
          &lt;h3&gt;Basic&lt;/h3&gt;
          &lt;div class="stat-value" style="font-size: 1.5rem;"&gt;₦45,000&lt;/div&gt;
          &lt;p style="color: #666; margin: 1rem 0;"&gt;5,000 emails/month&lt;/p&gt;
          &lt;button class="btn-action" onclick="selectPlan('Basic')"&gt;Choose Plan&lt;/button&gt;
        &lt;/div&gt;
        &lt;div class="stat-card" style="text-align: center; border-left: none; border-top: 4px solid #667eea;"&gt;
          &lt;h3&gt;Pro (Most Popular)&lt;/h3&gt;
          &lt;div class="stat-value" style="font-size: 1.5rem;"&gt;₦65,000&lt;/div&gt;
          &lt;p style="color: #666; margin: 1rem 0;"&gt;50,000 emails/month&lt;/p&gt;
          &lt;button class="btn-action" onclick="selectPlan('Pro')"&gt;Choose Plan&lt;/button&gt;
        &lt;/div&gt;
        &lt;div class="stat-card" style="text-align: center; border-left: none; border-top: 4px solid #667eea;"&gt;
          &lt;h3&gt;Enterprise&lt;/h3&gt;
          &lt;div class="stat-value" style="font-size: 1.5rem;"&gt;₦150,000&lt;/div&gt;
          &lt;p style="color: #666; margin: 1rem 0;"&gt;Unlimited emails/month&lt;/p&gt;
          &lt;button class="btn-action" onclick="selectPlan('Enterprise')"&gt;Choose Plan&lt;/button&gt;
        &lt;/div&gt;
      &lt;/div&gt;
    &lt;/div&gt;
  &lt;/div&gt;

  &lt;!-- Features Page --&gt;
  &lt;div id="features" class="page"&gt;
    &lt;div class="container" style="padding: 4rem 0;"&gt;
      &lt;h1 style="text-align: center; font-size: 2.5rem; margin-bottom: 3rem;"&gt;Our Features&lt;/h1&gt;
      &lt;div class="stats-grid"&gt;
        &lt;div class="stat-card"&gt;
          &lt;i class="fas fa-envelope" style="font-size: 2rem; color: #667eea; margin-bottom: 1rem;"&gt;&lt;/i&gt;
          &lt;h3&gt;Bulk Email&lt;/h3&gt;
          &lt;p style="color: #666;"&gt;Send thousands of emails instantly with high delivery rates&lt;/p&gt;
        &lt;/div&gt;
        &lt;div class="stat-card"&gt;
          &lt;i class="fas fa-sms" style="font-size: 2rem; color: #667eea; margin-bottom: 1rem;"&gt;&lt;/i&gt;
          &lt;h3&gt;SMS Marketing&lt;/h3&gt;
          &lt;p style="color: #666;"&gt;Direct access to mobile customers with SMS campaigns&lt;/p&gt;
        &lt;/div&gt;
        &lt;div class="stat-card"&gt;
          &lt;i class="fas fa-chart-line" style="font-size: 2rem; color: #667eea; margin-bottom: 1rem;"&gt;&lt;/i&gt;
          &lt;h3&gt;Advanced Analytics&lt;/h3&gt;
          &lt;p style="color: #666;"&gt;Track opens, clicks, and conversions with detailed reports&lt;/p&gt;
        &lt;/div&gt;
        &lt;div class="stat-card"&gt;
          &lt;i class="fas fa-lock" style="font-size: 2rem; color: #667eea; margin-bottom: 1rem;"&gt;&lt;/i&gt;
          &lt;h3&gt;Secure &amp; Reliable&lt;/h3&gt;
          &lt;p style="color: #666;"&gt;Enterprise-grade security with 99.9% uptime guarantee&lt;/p&gt;
        &lt;/div&gt;
      &lt;/div&gt;
    &lt;/div&gt;
  &lt;/div&gt;

  &lt;script&gt;
    const API_URL = 'http://localhost:5000/api';
    let currentUser = null;
    let currentPage = 'home';

    // Initialize
    document.addEventListener('DOMContentLoaded', () =&gt; {
      checkAuth();
      setupEventListeners();
      loadScriptPaystack();
    });

    function checkAuth() {
      const token = localStorage.getItem('token');
      const user = JSON.parse(localStorage.getItem('user') || 'null');
      
      if (token &amp;&amp; user) {
        currentUser = user;
        updateUIForLoggedIn();
        loadDashboard();
      }
    }

    function updateUIForLoggedIn() {
      document.getElementById('navButtons').style.display = 'none';
      document.getElementById('userMenu').style.display = 'flex';
      document.getElementById('userName').textContent = currentUser.name;
    }

    function setupEventListeners() {
      const hamburger = document.getElementById('hamburger');
      hamburger?.addEventListener('click', () =&gt; {
        document.getElementById('navMenu').classList.toggle('active');
      });

      // Close modals on outside click
      window.addEventListener('click', (e) =&gt; {
        if (e.target.id === 'loginModal') closeLoginModal();
        if (e.target.id === 'signupModal') closeSignupModal();
        if (e.target.id === 'paymentModal') closePaymentModal();
      });
    }

    // Navigation
    function navigateTo(page) {
      currentPage = page;
      document.querySelectorAll('.page').forEach(p =&gt; p.classList.remove('active'));
      
      if (page === 'dashboard') {
        if (!currentUser) {
          openLoginModal();
          return;
        }
        loadDashboard();
      }
      
      const el = document.getElementById(page);
      if (el) el.classList.add('active');
    }

    // Auth Functions
    async function handleLogin(e) {
      e.preventDefault();
      const email = document.getElementById('loginEmail').value;
      const password = document.getElementById('loginPassword').value;

      try {
        const res = await fetch(`${API_URL}/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });

        const data = await res.json();
        
        if (!res.ok) throw new Error(data.error);

        localStorage.setItem('token', data.token);
        localStorage.setItem('user', JSON.stringify(data.user));
        currentUser = data.user;
        
        showAlert('Login successful!', 'success');
        closeLoginModal();
        updateUIForLoggedIn();
        navigateTo('dashboard');
      } catch (error) {
        showAlert(error.message, 'error');
      }
    }

    async function handleSignup(e) {
      e.preventDefault();
      const name = document.getElementById('signupName').value;
      const email = document.getElementById('signupEmail').value;
      const password = document.getElementById('signupPassword').value;

      try {
        const res = await fetch(`${API_URL}/auth/signup`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, email, password })
        });

        const data = await res.json();
        
        if (!res.ok) throw new Error(data.error);

        localStorage.setItem('token', data.token);
        localStorage.setItem('user', JSON.stringify(data.user));
        currentUser = data.user;
        
        showAlert('Account created successfully!', 'success');
        closeSignupModal();
        updateUIForLoggedIn();
        navigateTo('dashboard');
      } catch (error) {
        showAlert(error.message, 'error');
      }
    }

    function logout() {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      currentUser = null;
      document.getElementById('navButtons').style.display = 'flex';
      document.getElementById('userMenu').style.display = 'none';
      navigateTo('home');
      showAlert('Logged out successfully', 'success');
    }

    // Dashboard
    async function loadDashboard() {
      navigateTo('dashboard');
      const token = localStorage.getItem('token');

      try {
        if (currentUser.isAdmin) {
          await loadAdminDashboard(token);
          document.getElementById('adminDashboard').style.display = 'block';
          document.getElementById('userDashboard').style.display = 'none';
        } else {
          await loadUserDashboard(token);
          document.getElementById('userDashboard').style.display = 'block';
          document.getElementById('adminDashboard').style.display = 'none';
        }
      } catch (error) {
        showAlert('Error loading dashboard: ' + error.message, 'error');
      }
    }

    async function loadUserDashboard(token) {
      try {
        const res = await fetch(`${API_URL}/user/dashboard`, {
          headers: { 'Authorization': `Bearer ${token}` }
        });

        const data = await res.json();

        document.getElementById('dashUserName').textContent = data.user.name;
        document.getElementById('userBalance').textContent = data.user.balance;
        document.getElementById('totalCampaigns').textContent = data.stats.totalCampaigns;
        document.getElementById('totalSpent').textContent = data.stats.totalSpent.toLocaleString();
        document.getElementById('currentPlan').textContent = data.user.plan;

        // Payment history
        const paymentRows = data.payments.map(p =&gt; `
          &lt;tr&gt;
            &lt;td&gt;${new Date(p.createdAt).toLocaleDateString()}&lt;/td&gt;
            &lt;td&gt;₦${p.amount.toLocaleString()}&lt;/td&gt;
            &lt;td&gt;&lt;span style="padding: 0.3rem 0.7rem; border-radius: 5px; background: ${p.status === 'completed' ? '#d4edda' : '#fff3cd'}; color: ${p.status === 'completed' ? '#155724' : '#856404'};"&gt;${p.status}&lt;/span&gt;&lt;/td&gt;
            &lt;td&gt;${p.reference}&lt;/td&gt;
          &lt;/tr&gt;
        `).join('');
        
        document.getElementById('paymentHistoryTable').innerHTML = paymentRows || '&lt;tr&gt;&lt;td colspan="4" style="text-align: center; color: #999;"&gt;No payments yet&lt;/td&gt;&lt;/tr&gt;';

        // Campaigns
        const campaignRows = data.campaigns.map(c =&gt; `
          &lt;tr&gt;
            &lt;td&gt;${c.type.toUpperCase()}&lt;/td&gt;
            &lt;td&gt;${c.recipientCount}&lt;/td&gt;
            &lt;td&gt;&lt;span style="padding: 0.3rem 0.7rem; border-radius: 5px; background: #d4edda; color: #155724;"&gt;${c.status}&lt;/span&gt;&lt;/td&gt;
            &lt;td&gt;${new Date(c.createdAt).toLocaleDateString()}&lt;/td&gt;
          &lt;/tr&gt;
        `).join('');
        
        document.getElementById('campaignsTable').innerHTML = campaignRows || '&lt;tr&gt;&lt;td colspan="4" style="text-align: center; color: #999;"&gt;No campaigns yet&lt;/td&gt;&lt;/tr&gt;';
      } catch (error) {
        showAlert('Error loading dashboard: ' + error.message, 'error');
      }
    }

    async function loadAdminDashboard(token) {
      try {
        const statsRes = await fetch(`${API_URL}/admin/stats`, {
          headers: { 'Authorization': `Bearer ${token}` }
        });

        const stats = await statsRes.json();
        document.getElementById('adminTotalUsers').textContent = stats.totalUsers;
        document.getElementById('adminTotalRevenue').textContent = stats.totalRevenue.toLocaleString();

        // Load users
        const usersRes = await fetch(`${API_URL}/admin/users`, {
          headers: { 'Authorization': `Bearer ${token}` }
        });

        const users = await usersRes.json();
        const userRows = users.map(u =&gt; `
          &lt;tr&gt;
            &lt;td&gt;${u.name}&lt;/td&gt;
            &lt;td&gt;${u.email}&lt;/td&gt;
            &lt;td&gt;${u.balance}&lt;/td&gt;
            &lt;td&gt;${u.plan}&lt;/td&gt;
            &lt;td&gt;
              &lt;button class="btn-action" onclick="viewUserDetails('${u._id}')"&gt;View&lt;/button&gt;
              &lt;button class="btn-action danger" onclick="deleteUser('${u._id}')"&gt;Delete&lt;/button&gt;
            &lt;/td&gt;
          &lt;/tr&gt;
        `).join('');

        document.getElementById('adminUsersTable').innerHTML = userRows;

        // Recent payments
        const paymentRows = stats.recentPayments.map(p =&gt; `
          &lt;tr&gt;
            &lt;td&gt;User #${p.userId}&lt;/td&gt;
            &lt;td&gt;₦${p.amount.toLocaleString()}&lt;/td&gt;
            &lt;td&gt;&lt;span style="padding: 0.3rem 0.7rem; border-radius: 5px; background: ${p.status === 'completed' ? '#d4edda' : '#fff3cd'}; color: ${p.status === 'completed' ? '#155724' : '#856404'};"&gt;${p.status}&lt;/span&gt;&lt;/td&gt;
            &lt;td&gt;${new Date(p.createdAt).toLocaleDateString()}&lt;/td&gt;
          &lt;/tr&gt;
        `).join('');

        document.getElementById('adminPaymentsTable').innerHTML = paymentRows;
      } catch (error) {
        showAlert('Error loading admin dashboard: ' + error.message, 'error');
      }
    }

    async function deleteUser(userId) {
      if (!confirm('Are you sure you want to delete this user?')) return;

      const token = localStorage.getItem('token');
      try {
        const res = await fetch(`${API_URL}/admin/user/${userId}`, {
          method: 'DELETE',
          headers: { 'Authorization': `Bearer ${token}` }
        });

        if (!res.ok) throw new Error('Failed to delete user');
        
        showAlert('User deleted successfully', 'success');
        loadAdminDashboard(token);
      } catch (error) {
        showAlert(error.message, 'error');
      }
    }

    // Payment Functions
    async function handlePayment(e) {
      e.preventDefault();
      const plan = document.getElementById('planSelect').value;
      const amounts = { Basic: 45000, Pro: 65000, Enterprise: 150000 };
      const token = localStorage.getItem('token');

      try {
        const res = await fetch(`${API_URL}/payments/initialize`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${token}`
          },
          body: JSON.stringify({ amount: amounts[plan], plan })
        });

        const data = await res.json();

        if (!res.ok) throw new Error(data.error);

        // Redirect to Paystack
        window.location.href = data.authorizationUrl;
      } catch (error) {
        showAlert(error.message, 'error');
      }
    }

    function selectPlan(plan) {
      if (!currentUser) {
        openLoginModal();
        return;
      }
      document.getElementById('planSelect').value = plan;
      openPaymentModal();
    }

    function loadScriptPaystack() {
      const script = document.createElement('script');
      script.src = 'https://js.paystack.co/v1/inline.js';
      document.body.appendChild(script);
    }

    // Modal Functions
    function openLoginModal() { document.getElementById('loginModal').classList.add('active'); }
    function closeLoginModal() { document.getElementById('loginModal').classList.remove('active'); }
    function openSignupModal() { document.getElementById('signupModal').classList.add('active'); }
    function closeSignupModal() { document.getElementById('signupModal').classList.remove('active'); }
    function openPaymentModal() { document.getElementById('paymentModal').classList.add('active'); }
    function closePaymentModal() { document.getElementById('paymentModal').classList.remove('active'); }

    function switchToSignup() { closeLoginModal(); setTimeout(() =&gt; openSignupModal(), 300); }
    function switchToLogin() { closeSignupModal(); setTimeout(() =&gt; openLoginModal(), 300); }

    function showAlert(message, type) {
      const container = document.getElementById('alertContainer');
      const alert = document.createElement('div');
      alert.className = `alert ${type}`;
      alert.textContent = message;
      container.innerHTML = '';
      container.appendChild(alert);
      setTimeout(() =&gt; alert.remove(), 5000);
    }

    async function viewUserDetails(userId) {
      const token = localStorage.getItem('token');
      try {
        const res = await fetch(`${API_URL}/admin/user/${userId}`, {
          headers: { 'Authorization': `Bearer ${token}` }
        });

        const data = await res.json();
        const details = `
          User: ${data.user.name}\nEmail: ${data.user.email}\nBalance: ${data.user.balance}\n
          Plan: ${data.user.plan}\nCampaigns: ${data.campaigns.length}\nPayments: ${data.payments.length}
        `;
        alert(details);
      } catch (error) {
        showAlert('Error loading user details: ' + error.message, 'error');
      }
    }
  &lt;/script&gt;
&lt;/body&gt;
&lt;/html&gt;;Login&lt;/button&gt;
      &lt;/form&gt;
      &lt;p style="text-align: center; margin-top: 1rem;"&gt;Don't have an account? &lt;a href="#" onclick="switchToSignup()" style="color: #667eea; text-decoration: none;"&gt;Sign up&lt;/a&gt;&lt;/p&gt;
    &lt;/div&gt;
  &lt;/div&gt;

  &lt;!-- Signup Modal --&gt;
  &lt;div id="signupModal" class="modal"&gt;
    &lt;div class="modal-content"&gt;
      &lt;button class="close-modal" onclick="closeSignupModal()"&gt;&times;&lt;/button&gt;
      &lt;h2 style="margin-bottom: 1.5rem;"&gt;Create Account&lt;/h2&gt;
      &lt;form id="signupForm" onsubmit="handleSignup(event)"&gt;
        &lt;div class="form-group"&gt;
          &lt;label&gt;Full Name&lt;/label&gt;
          &lt;input type="text" id="signupName" required&gt;
        &lt;/div&gt;
        &lt;div class="form-group"&gt;
          &lt;label&gt;Email&lt;/label&gt;
          &lt;input type="email" id="signupEmail" required&gt;
        &lt;/div&gt;
        &lt;div class="form-group"&gt;
          &lt;label&gt;Password (min 8 chars)&lt;/label&gt;
          &lt;input type="password" id="signupPassword" minlength="8" required&gt;
        &lt;/div&gt;
        &lt;button type="submit" class="modal-btn"&gt