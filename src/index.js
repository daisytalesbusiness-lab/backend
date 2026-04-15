require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const multer = require('multer');
const app = express();
const port = process.env.PORT || 4000;

const allowedOrigins = [
  'http://localhost:5173',
  'http://localhost:4173',
  process.env.FRONTEND_URL,
  process.env.ADMIN_FRONTEND_URL,
].filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
}));
app.use(express.json());

app.use(
  '/static',
  express.static(path.join(__dirname, '../../frontend/image'))
);

app.use(
  '/uploads',
  express.static(path.join(__dirname, '../uploads'))
);

// Basic health check
app.get('/api/health', (req, res) => res.json({status: 'ok'}));

const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();

async function ensureDefaultCategories() {
  if (!prisma.category) return;

  const defaults = [
    { name: 'Clay', slug: 'clay' },
    { name: 'Thread', slug: 'thread' },
    { name: 'Resin', slug: 'resin' },
  ];

  await Promise.all(
    defaults.map((c) =>
      prisma.category.upsert({
        where: { slug: c.slug },
        update: { name: c.name },
        create: { name: c.name, slug: c.slug },
      })
    )
  );
}

function getBearerToken(req) {
  const header = req.headers.authorization;
  if (!header) return null;
  const [type, token] = String(header).split(' ');
  if (type !== 'Bearer' || !token) return null;
  return token;
}

function requireAdmin(req, res, next) {
  const token = getBearerToken(req);
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  if (!process.env.JWT_SECRET) return res.status(500).json({ error: 'JWT_SECRET is not set' });

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    if (payload?.role !== 'ADMIN') return res.status(403).json({ error: 'Forbidden' });
    req.user = payload;
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
}

function prismaUniqueErrorMessage(err) {
  if (!err || err.code !== 'P2002') return null;
  const target = err?.meta?.target;
  if (Array.isArray(target)) {
    if (target.includes('email')) return 'Email already registered';
    if (target.includes('phone')) return 'Phone already registered';
  }
  return 'Already exists';
}

function makeOrderNumber() {
  const ts = Date.now();
  const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `ORD-${ts}-${rand}`;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

const passwordResetStore = new Map();

async function sendPasswordResetEmail({ toEmail, resetLink }) {
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  const from = process.env.SMTP_FROM || process.env.SMTP_USER;

  if (!host || !user || !pass || !from) {
    console.log('[password-reset] Reset link:', resetLink);
    return;
  }

  try {
    const nodemailer = require('nodemailer');

    const port = Number(process.env.SMTP_PORT || 587);
    const secure = String(process.env.SMTP_SECURE || '').toLowerCase() === 'true';
    const transporter = nodemailer.createTransport({
      host,
      port,
      secure,
      auth: { user, pass },
    });

    await transporter.sendMail({
      from,
      to: toEmail,
      subject: 'Daisee Tales Admin Password Reset',
      text: `Reset your password using this link: ${resetLink}`,
      html: `<p>Reset your password using this link:</p><p><a href="${resetLink}">${resetLink}</a></p>`,
    });
  } catch (err) {
    console.log('[password-reset] Failed to send email, logging reset link instead:', err?.message || err);
    console.log('[password-reset] Reset link:', resetLink);
  }
}

const uploadStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    const uploadDir = path.join(__dirname, '../uploads');
    fs.mkdirSync(uploadDir, { recursive: true });
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const ext = String(path.extname(file.originalname) || '').toLowerCase();
    const safeExt = ['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(ext) ? ext : '.jpg';
    const name = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${safeExt}`;
    cb(null, name);
  },
});

const upload = multer({
  storage: uploadStorage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const mime = String(file.mimetype || '').toLowerCase();
    if (!mime.startsWith('image/')) return cb(new Error('Only image files are allowed'));
    cb(null, true);
  },
});

function monthRange(d) {
  const start = new Date(d.getFullYear(), d.getMonth(), 1, 0, 0, 0, 0);
  const end = new Date(d.getFullYear(), d.getMonth() + 1, 1, 0, 0, 0, 0);
  return { start, end };
}

app.post('/api/orders', async (req, res) => {
  const { customerName, customerEmail, customerPhone, currency, items } = req.body || {};
  if (!customerName || !customerEmail || !customerPhone) {
    return res.status(400).json({ error: 'customerName, customerEmail, and customerPhone are required' });
  }
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'items must be a non-empty array' });
  }

  if (!prisma.order) {
    return res.status(500).json({
      error: 'Orders are not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const orderNumber = makeOrderNumber();
    const normalizedEmail = String(customerEmail).trim().toLowerCase();
    const normalizedPhone = String(customerPhone).trim();
    const normalizedName = String(customerName).trim();

    const resolvedItems = [];
    for (const item of items) {
      const quantity = Number(item?.quantity || 0);
      if (!Number.isFinite(quantity) || quantity <= 0) {
        return res.status(400).json({ error: 'Each item must have a positive quantity' });
      }

      const productId = item?.productId != null ? Number(item.productId) : null;
      let product = null;
      if (productId && Number.isFinite(productId)) {
        product = await prisma.product.findUnique({ where: { id: productId } });
        if (!product) return res.status(400).json({ error: `Invalid productId: ${productId}` });
      }

      const productName = String(item?.productName || product?.title || '').trim();
      if (!productName) return res.status(400).json({ error: 'Each item must have productName (or valid productId)' });

      const unitPrice = product ? Number(product.price) : Number(item?.unitPrice);
      if (!Number.isFinite(unitPrice) || unitPrice < 0) {
        return res.status(400).json({ error: 'Each item must have a valid unitPrice (or valid productId)' });
      }

      resolvedItems.push({
        productId: product ? product.id : null,
        productName,
        unitPrice,
        quantity,
      });
    }

    const totalAmount = resolvedItems.reduce((sum, it) => sum + it.unitPrice * it.quantity, 0);
    const order = await prisma.order.create({
      data: {
        orderNumber,
        status: 'PENDING',
        totalAmount,
        currency: currency ? String(currency).trim().toUpperCase() : 'INR',
        customerName: normalizedName,
        customerEmail: normalizedEmail,
        customerPhone: normalizedPhone,
        items: {
          create: resolvedItems,
        }
      },
      include: { items: true },
    });

    return res.status(201).json(order);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/forgot-password', async (req, res) => {
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: 'email is required' });

  if (!prisma.user) {
    return res.status(500).json({
      error: 'Auth is not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  const normalizedEmail = String(email).trim().toLowerCase();

  try {
    const user = await prisma.user.findUnique({ where: { email: normalizedEmail } });
    if (!user || user.role !== 'ADMIN') {
      return res.json({ status: 'ok' });
    }

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = sha256Hex(rawToken);
    const ttlMin = Number(process.env.RESET_PASSWORD_TOKEN_TTL_MIN || 30);
    const expiresAt = new Date(Date.now() + ttlMin * 60 * 1000);

    passwordResetStore.set(tokenHash, { userId: user.id, expiresAt: expiresAt.getTime() });

    try {
      await prisma.user.update({
        where: { id: user.id },
        data: {
          resetPasswordTokenHash: tokenHash,
          resetPasswordTokenExpiresAt: expiresAt,
        },
      });
    } catch (err) {
      const msg = String(err?.message || '');
      if (!msg.includes('Unknown argument') || !msg.includes('resetPasswordTokenHash')) {
        throw err;
      }
    }

    const baseUrl = process.env.ADMIN_FRONTEND_URL || req.headers.origin || 'http://localhost:5173';
    const resetLink = `${String(baseUrl).replace(/\/$/, '')}/reset-password?token=${rawToken}`;

    await sendPasswordResetEmail({ toEmail: user.email, resetLink });
    return res.json({ status: 'ok' });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/reset-password', async (req, res) => {
  const { token, password, confirmPassword } = req.body || {};
  if (!token) return res.status(400).json({ error: 'token is required' });
  if (!password || !confirmPassword) return res.status(400).json({ error: 'password and confirmPassword are required' });
  if (String(password) !== String(confirmPassword)) return res.status(400).json({ error: 'Passwords do not match' });

  if (!prisma.user) {
    return res.status(500).json({
      error: 'Auth is not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const tokenHash = sha256Hex(token);
    const now = new Date();

    let userId = null;

    try {
      const user = await prisma.user.findFirst({
        where: {
          role: 'ADMIN',
          resetPasswordTokenHash: tokenHash,
          resetPasswordTokenExpiresAt: { gt: now },
        },
        select: { id: true },
      });
      userId = user?.id || null;
    } catch (err) {
      const msg = String(err?.message || '');
      if (!msg.includes('Unknown argument') || !msg.includes('resetPasswordTokenHash')) {
        throw err;
      }
    }

    if (!userId) {
      const entry = passwordResetStore.get(tokenHash);
      if (!entry || Number(entry.expiresAt) <= Date.now()) {
        return res.status(400).json({ error: 'Invalid or expired reset token' });
      }
      userId = entry.userId;
    }

    const passwordHash = await bcrypt.hash(String(password), 10);

    await prisma.user.update({
      where: { id: userId },
      data: { passwordHash },
    });

    passwordResetStore.delete(tokenHash);

    try {
      await prisma.user.update({
        where: { id: userId },
        data: {
          resetPasswordTokenHash: null,
          resetPasswordTokenExpiresAt: null,
        },
      });
    } catch (err) {
      const msg = String(err?.message || '');
      if (!msg.includes('Unknown argument') || !msg.includes('resetPasswordTokenHash')) {
        throw err;
      }
    }

    return res.json({ status: 'ok' });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/register', async (req, res) => {
  const { phone, email, password } = req.body || {};
  if (!phone || !email || !password) {
    return res.status(400).json({ error: 'phone, email, and password are required' });
  }

  if (!prisma.user) {
    return res.status(500).json({
      error: 'Auth is not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const normalizedEmail = String(email).trim().toLowerCase();
    const normalizedPhone = String(phone).trim();

    const passwordHash = await bcrypt.hash(String(password), 10);

    const user = await prisma.user.create({
      data: {
        email: normalizedEmail,
        phone: normalizedPhone,
        passwordHash,
        role: 'USER'
      },
      select: { id: true, name: true, email: true, phone: true, role: true, createdAt: true }
    });

    return res.status(201).json(user);
  } catch (err) {
    const msg = prismaUniqueErrorMessage(err);
    if (msg) return res.status(409).json({ error: msg });
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/register-admin', async (req, res) => {
  const { name, phone, email, password } = req.body || {};
  if (!name || !phone || !email || !password) {
    return res.status(400).json({ error: 'name, phone, email, and password are required' });
  }

  if (!prisma.user) {
    return res.status(500).json({
      error: 'Auth is not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const normalizedName = String(name).trim();
    const normalizedEmail = String(email).trim().toLowerCase();
    const normalizedPhone = String(phone).trim();

    const existingAdmin = await prisma.user.findFirst({
      where: {
        role: 'ADMIN',
        OR: [{ email: normalizedEmail }, { phone: normalizedPhone }]
      },
      select: { id: true }
    });
    if (existingAdmin) {
      return res.status(409).json({ error: 'An admin with this email or phone already exists' });
    }

    const passwordHash = await bcrypt.hash(String(password), 10);

    const user = await prisma.user.create({
      data: {
        name: normalizedName,
        email: normalizedEmail,
        phone: normalizedPhone,
        passwordHash,
        role: 'ADMIN'
      },
      select: { id: true, name: true, email: true, phone: true, role: true, createdAt: true }
    });

    return res.status(201).json(user);
  } catch (err) {
    const msg = prismaUniqueErrorMessage(err);
    if (msg) return res.status(409).json({ error: msg });
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'email and password are required' });
  }

  if (!prisma.user) {
    return res.status(500).json({
      error: 'Auth is not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ error: 'JWT_SECRET is not set' });
  }

  try {
    const normalizedEmail = String(email).trim().toLowerCase();
    const user = await prisma.user.findUnique({ where: { email: normalizedEmail } });
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const ok = await bcrypt.compare(String(password), user.passwordHash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign(
      { userId: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    return res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, phone: user.phone, role: user.role }
    });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.get('/api/products', async (req, res) => {
  const items = await prisma.product.findMany({ include: { category: true } });
  res.json(items);
});

app.get('/api/categories', async (req, res) => {
  const items = await prisma.category.findMany({ orderBy: { name: 'asc' } });
  res.json(items);
});

app.get('/api/products/:id', async (req, res) => {
  const id = Number(req.params.id);
  const p = await prisma.product.findUnique({ where: { id }, include: { category: true } });
  if (!p) return res.status(404).json({ error: 'Not found' });
  res.json(p);
});

app.get('/api/admin/dashboard-summary', requireAdmin, async (req, res) => {
  if (!prisma.order) {
    return res.status(500).json({
      error: 'Orders are not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const now = new Date();
    const thisMonth = monthRange(now);
    const lastMonth = monthRange(new Date(now.getFullYear(), now.getMonth() - 1, 1));

    const [
      productsCount,
      ordersCount,
      pendingOrdersCount,
      totalAgg,
      thisMonthAgg,
      lastMonthAgg,
      recentOrders,
    ] = await Promise.all([
      prisma.product.count(),
      prisma.order.count(),
      prisma.order.count({ where: { status: 'PENDING' } }),
      prisma.order.aggregate({ _sum: { totalAmount: true } }),
      prisma.order.aggregate({ _sum: { totalAmount: true }, where: { createdAt: { gte: thisMonth.start, lt: thisMonth.end } } }),
      prisma.order.aggregate({ _sum: { totalAmount: true }, where: { createdAt: { gte: lastMonth.start, lt: lastMonth.end } } }),
      prisma.order.findMany({
        orderBy: { createdAt: 'desc' },
        take: 5,
        include: { items: true },
      }),
    ]);

    return res.json({
      productsCount,
      ordersCount,
      pendingOrdersCount,
      revenueTotal: totalAgg?._sum?.totalAmount || 0,
      revenueThisMonth: thisMonthAgg?._sum?.totalAmount || 0,
      revenueLastMonth: lastMonthAgg?._sum?.totalAmount || 0,
      recentOrders,
    });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.get('/api/admin/orders', requireAdmin, async (req, res) => {
  if (!prisma.order) {
    return res.status(500).json({
      error: 'Orders are not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const items = await prisma.order.findMany({
      orderBy: { createdAt: 'desc' },
      include: { items: true },
    });
    return res.json(items);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.get('/api/admin/orders/:id', requireAdmin, async (req, res) => {
  if (!prisma.order) {
    return res.status(500).json({
      error: 'Orders are not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const id = Number(req.params.id);
    const order = await prisma.order.findUnique({
      where: { id },
      include: { items: true },
    });
    if (!order) return res.status(404).json({ error: 'Not found' });
    return res.json(order);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.patch('/api/admin/orders/:id/status', requireAdmin, async (req, res) => {
  const { status } = req.body || {};
  if (!status) return res.status(400).json({ error: 'status is required' });
  if (!prisma.order) {
    return res.status(500).json({
      error: 'Orders are not ready (Prisma Client is out of date). Run: npx prisma generate'
    });
  }

  try {
    const id = Number(req.params.id);
    const updated = await prisma.order.update({
      where: { id },
      data: { status: String(status).trim().toUpperCase() },
      include: { items: true },
    });
    return res.json(updated);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

// Admin routes
app.post('/api/admin/uploads', requireAdmin, upload.single('image'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'image is required' });
  const urlPath = `/uploads/${req.file.filename}`;
  return res.status(201).json({ url: urlPath });
});

app.post('/api/admin/products', requireAdmin, async (req, res) => {
  const { title, categoryId, price, stock, featured, description, slug, imageUrl } = req.body;
  try {
    const product = await prisma.product.create({
      data: {
        title,
        categoryId,
        price: Number(price),
        stock: Number(stock),
        featured: !!featured,
        description,
        slug,
        imageUrl: imageUrl ? String(imageUrl).trim() : null,
      }
    });
    res.status(201).json(product);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.put('/api/admin/products/:id', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  try {
    const product = await prisma.product.update({ where: { id }, data: req.body });
    res.json(product);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  await prisma.product.delete({ where: { id } });
  res.json({ status: 'deleted' });
});

ensureDefaultCategories()
  .catch((err) => console.error('Failed to ensure default categories', err));

app.listen(port, () => console.log(`Server running on ${port}`));
