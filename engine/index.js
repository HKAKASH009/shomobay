const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors'); // 1. Added CORS Import

const app = express();

// 2. Enable CORS Middleware so your React App can connect safely
app.use(cors({
  origin: 'http://localhost:3000', // Allows your React local server port
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json()); // Middleware to parse JSON request bodies

// --------------------------------------------------------------------------
// Configuration & Environment Constants
// --------------------------------------------------------------------------
const PORT = 3002;
const MONGO_URI = 'mongodb://127.0.0.1:27017/sks_db'; 
const JWT_SECRET = 'SUPER_SECRET_CRYPTO_KEY_FOR_JWT_SIGNING'; 

// --------------------------------------------------------------------------
// Database Connection
// --------------------------------------------------------------------------
mongoose.connect(MONGO_URI)
  .then(() => console.log('Successfully connected to MongoDB Database.'))
  .catch((err) => console.error('MongoDB initial connection error:', err));

// --------------------------------------------------------------------------
// Schema 1: User Schema Definition
// --------------------------------------------------------------------------
const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true
  },
  password_hash: {
    type: String,
    required: true
  },
  role: {
    type: String,
    enum: ['admin', 'manager', 'employee'],
    default: 'employee'
  },
  joining_date: {
    type: Date,
    default: Date.now 
  }
});

const User = mongoose.model('User', userSchema);

// --------------------------------------------------------------------------
// Authentication Endpoints
// --------------------------------------------------------------------------

// 1. SIGNUP ENDPOINT
app.post('/signup', async (req, res) => {
  try {
    const { username, password, role } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const existingUser = await User.findOne({ username });
    if (existingUser) {
      return res.status(400).json({ error: 'Username is already taken.' });
    }

    const salt = await bcrypt.genSalt(10);
    const password_hash = await bcrypt.hash(password, salt);

    const newUser = new User({
      username,
      password_hash,
      role
    });

    await newUser.save();

    res.status(201).json({
      message: 'User registered successfully!',
      user: {
        id: newUser._id,
        username: newUser.username,
        role: newUser.role,
        joining_date: newUser.joining_date
      }
    });

  } catch (error) {
    console.error('Error in signup route:', error);
    res.status(500).json({ error: 'Internal server error during registration.' });
  }
});


// 2. LOGIN ENDPOINT
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    const token = jwt.sign(
      { id: user._id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(200).json({
      message: 'Login successful!',
      token,
      user: {
        id: user._id,
        username: user.username,
        role: user.role
      }
    });

  } catch (error) {
    console.error('Error in login route:', error);
    res.status(500).json({ error: 'Internal server error during authentication.' });
  }
});

// * 1. GET ALL USERS ROUTE
//  * Fetches existing staff data for the dashboard table grid directory.
//  * Excludes the cryptographic password hash for security.
//  */
app.get('/api/users', async (req, res) => {
  try {
    // Fetch all records, returning only fields needed for the directory ui
    // Selecting password_hash: 0 ensures it is omitted from payload deliveries
    const users = await User.find({}, { password_hash: 0 }).sort({ joining_date: -1 });
    
    res.status(200).json(users);
  } catch (error) {
    console.error('Error fetching users directory:', error);
    res.status(500).json({ error: 'Internal server error while fetching user directory.' });
  }
});

/**
 * 2. ADMINISTRATIVE PASSWORD OVERRIDE ROUTE
 * Allows the admin to reset a staff member's password if it wasn't locally cached.
 */
app.put('/api/users/:id/reset-password', async (req, res) => {
  try {
    const { id } = req.params;
    const { newPassword } = req.body;

    if (!newPassword || newPassword.trim() === '') {
      return res.status(400).json({ error: 'New password value is required.' });
    }

    // Encrypt the incoming plaintext override value
    const salt = await bcrypt.genSalt(10);
    const updatedHash = await bcrypt.hash(newPassword, salt);

    // Update target document matching client ID matrix
    const updatedUser = await User.findByIdAndUpdate(
      id,
      { password_hash: updatedHash },
      { new: true }
    );

    if (!updatedUser) {
      return res.status(404).json({ error: 'Target staff member not found.' });
    }

    res.status(200).json({ message: 'Password updated successfully!' });
  } catch (error) {
    console.error('Error rewriting password matrix:', error);
    res.status(500).json({ error: 'Internal server error while updating credentials.' });
  }
});


// ==========================================================================
// Schema 2: Expense Schema Definition
// ==========================================================================
const expenseSchema = new mongoose.Schema({
  expense_type: {
    type: String,
    enum: ['Daily', 'Weekly', 'Monthly', 'Yearly'],
    required: true
  },
  category: {
    type: String,
    enum: [
      'Office Rent', 'Electricity Bill', 'Internet Bill', 
      'Staff Salary', 'Manager Salary', 'Tea & Snacks', 
      'Office Stationery', 'Conveyance', 'Mobile Bill', 'Others'
    ],
    required: true
  },
  amount: {
    type: Number,
    required: true
  },
  description: {
    type: String,
    required: true
  },
  date: {
    type: Date,
    default: Date.now
  },
  entered_by: {
    type: String,
    required: true
  }
});

const Expense = mongoose.model('Expense', expenseSchema);

// ==========================================================================
// Expense Management Endpoints
// ==========================================================================

// 1. POST '/api/expenses' (WRITE): Create a new expense entry
app.post('/api/expenses_add', async (req, res) => {
  try {
    const { expense_type, category, amount, description, entered_by, date } = req.body;

    if (!expense_type || !category || !amount || !description || !entered_by) {
      return res.status(400).json({ error: 'All fields are strictly required.' });
    }

    const newExpense = new Expense({
      expense_type,
      category,
      amount,
      description,
      entered_by,
      date: date || Date.now()
    });

    await newExpense.save();
    res.status(201).json({ message: 'Expense logged successfully!', expense: newExpense });
  } catch (error) {
    console.error('Error logging expense:', error);
    res.status(500).json({ error: 'Internal server error while logging expense.' });
  }
});

// 2. GET '/api/expenses' (READ): Fetch all expenses sorted by date (latest first)
app.get('/api/expenses', async (req, res) => {
  try {
    const expenses = await Expense.find().sort({ date: -1 });
    res.status(200).json(expenses);
  } catch (error) {
    console.error('Error fetching expenses:', error);
    res.status(500).json({ error: 'Internal server error while retrieving expenses.' });
  }
});

// 3. PUT '/api/expenses/:id' (EDIT): Update specific fields of an expense using req.params.id
app.put('/api/expenses/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const { expense_type, category, amount, description, date, entered_by } = req.body;

    const updatedExpense = await Expense.findByIdAndUpdate(
      id,
      { expense_type, category, amount, description, date, entered_by },
      { new: true, runValidators: true }
    );

    if (!updatedExpense) {
      return res.status(404).json({ error: 'Expense log target not found.' });
    }

    res.status(200).json({ message: 'Expense entry updated successfully!', expense: updatedExpense });
  } catch (error) {
    console.error('Error updating expense:', error);
    res.status(500).json({ error: 'Internal server error while altering expense path.' });
  }
});


// --- 🗄️ MONGOOSE SCHEMA INCOME/CREADT ---
const incomeSchema = new mongoose.Schema({
  source: {
    type: String,
    enum: ['loan_recovery', 'savings_deposit', 'other_income'],
    required: [true, 'Collection source is strictly required.']
  },
  member_no: {
    type: Number,
    // Conditional Validation at Database Layer
    validate: {
      validator: function(value) {
        // If source is loan_recovery or savings_deposit, member_no cannot be null or undefined
        if (this.source === 'loan_recovery' || this.source === 'savings_deposit') {
          return value !== null && value !== undefined;
        }
        return true;
      },
      message: 'Member number is strictly required for loan recoveries and savings deposits.'
    }
  },
  amount: {
    type: Number,
    required: [true, 'Amount is required.'],
    min: [0.01, 'Amount must be a positive number.']
  },
  date: {
    type: Date,
    default: Date.now,
    required: true
  },
  description: {
    type: String,
    required: [true, 'Description/Note is required.'],
    trim: true
  },
  collected_by: {
    type: String,
    required: [true, 'Collector staff username is required.'],
    trim: true
  }
}, { timestamps: true });

// Compile Income Model
const Income = mongoose.model('Income', incomeSchema);


// --- 🚀 FOUR EXPRESS API ENDPOINTS (FULL CRUD) ---

/**
 * 1. POST '/api/income' (CREATE/WRITE)
 * Receives payload, runs controller validation, and saves record to MongoDB.
 */
app.post('/api/income', async (req, res) => {
  try {
    const { source, member_no, amount, date, description, collected_by } = req.body;

    // Frontend Payload Guard Rule (Before hitting Database validator)
    if ((source === 'loan_recovery' || source === 'savings_deposit') && !member_no) {
      return res.status(400).json({ 
        error: `Member number is strictly required when the source is "${source}".` 
      });
    }

    const newIncome = new Income({
      source,
      member_no: (source === 'other_income') ? (member_no || null) : member_no,
      amount,
      date: date || new Date(),
      description,
      collected_by
    });

    const savedIncome = await newIncome.save();
    res.status(201).json({ 
      success: true, 
      message: 'Income record saved successfully.', 
      income: savedIncome 
    });
  } catch (err) {
    console.error('Error creating income:', err);
    if (err.name === 'ValidationError') {
      return res.status(400).json({ error: err.message });
    }
    res.status(500).json({ error: 'Internal server error occurred while processing collection.' });
  }
});

/**
 * 2. GET '/api/income' (READ)
 * Fetches all collections sorted dynamically by date in descending order (latest first).
 */
app.get('/api/income', async (req, res) => {
  try {
    const collections = await Income.find({}).sort({ date: -1 });
    res.status(200).json(collections);
  } catch (err) {
    console.error('Error fetching income:', err);
    res.status(500).json({ error: 'Failed to fetch tracking history from server.' });
  }
});

/**
 * 3. PUT '/api/income/:id' (EDIT/UPDATE)
 * Updates specific fields using document targeting. Re-triggers conditional check safely.
 */
app.put('/api/income/:id', async (req, res) => {
  try {
    const { source, member_no, amount, date, description, collected_by } = req.body;

    // Check if the targeted document exists first
    const existingRecord = await Income.findById(req.params.id);
    if (!existingRecord) {
      return res.status(404).json({ error: 'Requested collection log entry not found.' });
    }

    // Determine values considering current request body modifications
    const evaluatedSource = source || existingRecord.source;
    const evaluatedMemberNo = member_no !== undefined ? member_no : existingRecord.member_no;

    // Validate update parameters integrity
    if ((evaluatedSource === 'loan_recovery' || evaluatedSource === 'savings_deposit') && !evaluatedMemberNo) {
      return res.status(400).json({ 
        error: `Member number cannot be empty when collection source is set to "${evaluatedSource}".` 
      });
    }

    // Apply modifications to tracking schema properties
    existingRecord.source = evaluatedSource;
    existingRecord.member_no = (evaluatedSource === 'other_income') ? (evaluatedMemberNo || null) : evaluatedMemberNo;
    if (amount !== undefined) existingRecord.amount = amount;
    if (date !== undefined) existingRecord.date = date;
    if (description !== undefined) existingRecord.description = description;
    if (collected_by !== undefined) existingRecord.collected_by = collected_by;

    // Save triggers Mongoose execution context validation hooks
    const updatedIncome = await existingRecord.save();
    
    res.status(200).json({ 
      success: true, 
      message: 'Collection ledger entry modified successfully.', 
      income: updatedIncome 
    });
  } catch (err) {
    console.error('Error updating income entry:', err);
    if (err.name === 'ValidationError') {
      return res.status(400).json({ error: err.message });
    }
    res.status(500).json({ error: 'Server failed to process updates for this record.' });
  }
});

/**
 * 4. DELETE '/api/income/:id' (DELETE/REMOVE)
 * Exterminates a collection log document completely by its unique routing ObjectId parameters.
 */
app.delete('/api/income/:id', async (req, res) => {
  try {
    const deletedDocument = await Income.findByIdAndDelete(req.params.id);
    
    if (!deletedDocument) {
      return res.status(404).json({ error: 'Target record could not be found or has already been deleted.' });
    }

    res.status(200).json({ 
      success: true, 
      message: 'Income record successfully removed from the system registry.',
      deletedId: req.params.id
    });
  } catch (err) {
    console.error('Error deleting collection entry:', err);
    res.status(500).json({ error: 'Server failed to execute standard deletion sequences.' });
  }
});








const MemberSchema = new mongoose.Schema({
  member_no: { type: Number, unique: true, required: true },
  member_id: { type: String, unique: true, required: true },
  joining_date: { type: Date, required: true },
  status: { type: String, enum: ['active', 'closed'], default: 'active' },

  // 1. INLINE MEMBER DETAILS (No external schemas)
  member_details: {
    name: { type: String, required: true },
    spouse_name: { type: String },
    mother_name: { type: String, required: true },
    permanent_address: {
      village: { type: String, trim: true },
      post: { type: String, trim: true },
      thana: { type: String, trim: true },
      district: { type: String, trim: true }
    },
    present_address: {
      village: { type: String, trim: true },
      post: { type: String, trim: true },
      thana: { type: String, trim: true },
      district: { type: String, trim: true }
    },
    marital_status: { type: String },
    blood_group: { type: String },
    date_of_birth: { type: Date, required: true },
    age: { type: Number },
    profession: { type: String },
    organization: { type: String },
    nid_no: { type: String, required: true },
    mobile_no: { type: String, required: true },
    email: { type: String },
    mobile_banking_account: { type: String },
    family_members_count: { type: Number },
    earning_members_count: { type: Number },
    introducer_name: { type: String },
    introducer_member_no: { type: Number }
  },

  // 2. INLINE NOMINEE DETAILS
  nominee_details: {
    nominee_name: { type: String },
    nominee_spouse_name: { type: String },
    nominee_mother_name: { type: String },
    nominee_address: {
      village: { type: String, trim: true },
      post: { type: String, trim: true },
      thana: { type: String, trim: true },
      district: { type: String, trim: true }
    },
    relation: { type: String },
    nominee_nid_no: { type: String }
  },

  // 3. INLINE ACTIVE LOANS ARRAY
  active_loans: [{
    loan_code: { type: String, required: true, trim: true },
    loan_amount: { type: Number, required: true },
    interest_rate: { type: Number, required: true },
    total_payable: { type: Number, required: true },
    total_paid: { type: Number, default: 0 },
    total_due: { type: Number, required: true },
    total_installments: { type: Number, required: true },
    installments_paid: { type: Number, default: 0 },
    installment_amount: { type: Number, required: true },
    loan_status: { type: String, enum: ['running', 'paid', 'defaulted'], default: 'running' },
    
    // Nested Installment Ledger written fully inline
    installments_ledger: [{
      installment_no: { type: Number, required: true },
      expected_date: { type: Date, required: true },
      actual_paid_date: { type: Date },
      amount_expected: { type: Number, required: true },
      amount_paid: { type: Number, default: 0 },
      penalty_charged: { type: Number, default: 0 },
      payment_status: { type: String, enum: ['unpaid', 'paid', 'partial_paid'], default: 'unpaid' }
    }]
  }],

  // 4. INLINE SAVINGS OBJECT & LEDGER ARRAY
  savings: {
    total_savings_balance: { type: Number, default: 0 },
    savings_ledger: [{
      date: { type: Date, default: Date.now },
      deposit_amount: { type: Number, default: 0 },
      withdraw_amount: { type: Number, default: 0 },
      current_balance: { type: Number, required: true },
      collected_by: { type: String, required: true, trim: true }
    }]
  },

  // 5. INLINE SHARES ACCOUNT & LEDGER ARRAY
  shares_account: {
    total_shares_count: { type: Number, default: 0 },
    total_share_amount: { type: Number, default: 0 },
    dividend_earned: { type: Number, default: 0 },
    share_ledger: [{
      date: { type: Date, default: Date.now },
      action: { type: String, enum: ['buy', 'sell', 'dividend_add', 'dividend_withdraw'], required: true },
      shares_qty: { type: Number, required: true },
      amount: { type: Number, required: true },
      description: { type: String, trim: true }
    }]
  },

  // 6. INLINE FDR ACCOUNTS ARRAY
  fdr_accounts: [{
    fdr_code: { type: String, required: true },
    capital_amount: { type: Number, required: true },
    yearly_interest_rate: { type: Number, required: true },
    duration_years: { type: Number, required: true },
    start_date: { type: Date, required: true },
    mature_date: { type: Date, required: true },
    fdr_nominee_name: { type: String },
    fdr_status: { type: String, enum: ['active', 'matured', 'broken'], default: 'active' },
    interest_payout_ledger: [{
      payout_date: { type: Date },
      interest_amount: { type: Number },
      status: { type: String, enum: ['pending', 'paid'], default: 'paid' }
    }]
  }],

  // 7. INLINE GLOBAL MEMBER LEDGER ARRAY
  member_ledger: [{
    date: { type: Date, default: Date.now },
    transaction_type: { type: String, enum: ['loan_disbursement', 'installment_pay', 'savings_deposit', 'savings_withdraw', 'share_purchase', 'fdr_initiate', 'fdr_payout'] },
    reference_id: { type: String },
    credit: { type: Number, default: 0 },
    debit: { type: Number, default: 0 },
    description: { type: String },
    entered_by: { type: String }
  }]
}, {
  timestamps: true
});

mongoose.model('Member', MemberSchema);


// ==========================================================================
// COOPERATIVE SOCIETY MEMBERS RESOURCE ENDPOINTS (INLINE SYNTAX)
// ==========================================================================

/**
 * Endpoint 1: POST '/api/members' (CREATE INITIAL PROFILE - STEP 1)
 * Initializes a member document registry with unique core tracking metrics.
 */
app.post('/api/members', async (req, res) => {
  try {
    const { member_no, member_id, joining_date } = req.body;

    if (!member_no || !member_id || !joining_date) {
      return res.status(400).json({ error: 'member_no, member_id এবং joining_date আবশ্যক।' });
    }

    // Check for duplicate keys
    const existingNo = await mongoose.model('Member').findOne({ member_no });
    if (existingNo) return res.status(400).json({ error: 'এই সদস্য নাম্বারটি (Member No) ইতিমধ্যে নিবন্ধিত রয়েছে।' });

    const existingId = await mongoose.model('Member').findOne({ member_id });
    if (existingId) return res.status(400).json({ error: 'এই ট্র্যাকিং আইডিটি (Member ID) ইতিমধ্যে সিস্টেমে বিদ্যমান।' });

    // Instantiating with placeholder values for nested required fields
    // This satisfies Mongoose validation rules during Step 1 initialization
    const newMember = new (mongoose.model('Member'))({
      member_no,
      member_id,
      joining_date,
      status: 'active',
      member_details: {
        name: 'Draft / খসড়া',
        mother_name: 'Pending / অমীমাংসিত',
        nid_no: 'Pending / অমীমাংসিত',
        mobile_no: 'Pending / অমীমাংসিত',
        date_of_birth: new Date() // Temporary placeholder date
      }
    });

    await newMember.save();
    res.status(201).json({ success: true, message: 'সদস্য প্রোফাইল সফলভাবে তৈরি হয়েছে।', member: newMember });
  } catch (err) {
    console.error('Error in member step-1 initialization:', err);
    res.status(500).json({ error: 'সার্ভারে অভ্যন্তরীণ সমস্যা তৈরি হয়েছে।' });
  }
});

/**
 * Endpoint 2: PUT '/api/members/:id' (UPDATE DATA PROFILES - STEP 2)
 * Hydrates the internal nested member_details and nominee_details properties.
 */
app.put('/api/members/:id', async (req, res) => {
  try {
    const { member_details, nominee_details } = req.body;

    if (!member_details || !member_details.name || !member_details.mother_name || !member_details.nid_no || !member_details.mobile_no || !member_details.date_of_birth) {
      return res.status(400).json({ error: 'সদস্যের নাম, মাতার নাম, এনআইডি, মোবাইল নম্বর এবং জন্ম তারিখ অবশ্যই প্রদান করতে হবে।' });
    }

    const updatedMember = await mongoose.model('Member').findByIdAndUpdate(
      req.params.id,
      {
        $set: {
          member_details: member_details,
          nominee_details: nominee_details
        }
      },
      { new: true, runValidators: true }
    );

    if (!updatedMember) {
      return res.status(404).json({ error: 'নির্দিষ্ট সদস্যের রেকর্ড খুঁজে পাওয়া যায়নি।' });
    }

    res.status(200).json({ success: true, message: 'সদস্যের বিস্তারিত তথ্য হালনাগাদ করা হয়েছে।', member: updatedMember });
  } catch (err) {
    console.error('Error updating member details:', err);
    res.status(500).json({ error: 'তথ্য সংরক্ষণ করার সময় সার্ভার ত্রুটি ঘটেছে।' });
  }
});

/**
 * Endpoint 3: GET '/api/members' (READ ALL RECORD STRINGS - GRID MATRIX)
 * Fetches profile lines indexed sequentially by their physical form placement indexes.
 */
app.get('/api/members', async (req, res) => {
  try {
    const membersList = await mongoose.model('Member')
      .find({}, 'member_no member_id joining_date member_details.name member_details.mobile_no status')
      .sort({ member_no: 1 });
    
    res.status(200).json(membersList);
  } catch (err) {
    console.error('Error fetching members list:', err);
    res.status(500).json({ error: 'সদস্য তালিকা সংগ্রহ করতে ব্যর্থ।' });
  }
});

/**
 * Endpoint 4: GET '/api/members/:id' (READ POPULATED TARGET DATA - PRINT REPLICA)
 * Recovers every document tree attribute to completely pre-fill the printable canvas sheet.
 */
app.get('/api/members/:id', async (req, res) => {
  try {
    const memberDocument = await mongoose.model('Member').findById(req.params.id);
    
    if (!memberDocument) {
      return res.status(404).json({ error: 'অনুরোধকৃত সদস্যের ডাটাবেজ ফাইল পাওয়া যায়নি।' });
    }

    res.status(200).json(memberDocument);
  } catch (err) {
    console.error('Error fetching member profile history:', err);
    res.status(500).json({ error: 'সদস্যের প্রিন্ট ফাইল প্রসেস করতে ত্রুটি হয়েছে।' });
  }
});









// --------------------------------------------------------------------------
// Server Initialization
// --------------------------------------------------------------------------
app.listen(PORT, () => {
  console.log(`Express server successfully initialized and running at http://localhost:${PORT}`);
});