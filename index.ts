import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import rateLimit from 'express-rate-limit';
import passport from 'passport';
import { Strategy as GoogleStrategy } from 'passport-google-oauth20';
import { z } from 'zod';

dotenv.config();

const app = express();
const port = process.env.PORT || 5000;
const mongoUri = process.env.MONGODB_URI as string;
const jwtSecret = process.env.JWT_SECRET as string;

app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:3000', credentials: true }));
app.use(express.json());
app.use(cookieParser());
app.use(passport.initialize());

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  message: { success: false, message: 'অনেক বেশি রিকোয়েস্ট হয়ে গেছে' },
});
app.use(generalLimiter);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { success: false, message: 'বার বার চেষ্টা করছো, একটু বিরতি নাও' },
});

mongoose.set('bufferCommands', false);
mongoose.connection.on('error', (err) => console.error('❌ Mongoose runtime error:', err.message));
mongoose.connection.on('disconnected', () => console.warn('⚠️ Mongoose disconnected!'));

class AppError extends Error {
  statusCode: number;
  constructor(message: string, statusCode: number) {
    super(message);
    this.statusCode = statusCode;
  }
}

interface IUser extends mongoose.Document {
  name: string;
  email: string;
  password?: string;
  role: string;
  provider: 'local' | 'google';
  googleId?: string;
  avatar?: string;
  comparePassword(candidatePassword: string): Promise<boolean>;
}

const userSchema = new mongoose.Schema<IUser>(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, minlength: 6, select: false },
    role: { type: String, enum: ['user', 'admin'], default: 'user' },
    provider: { type: String, enum: ['local', 'google'], default: 'local' },
    googleId: { type: String },
    avatar: { type: String, default: '' },
  },
  { timestamps: true }
);

userSchema.pre('save', async function () {
  if (!this.isModified('password') || !this.password) return;
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
});

userSchema.methods.comparePassword = async function (candidatePassword: string) {
  if (!this.password) return false;
  return bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model<IUser>('User', userSchema);

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  passport.use(
    new GoogleStrategy(
      {
        clientID: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        callbackURL: process.env.GOOGLE_CALLBACK_URL || '/api/auth/google/callback',
      },
      async (accessToken, refreshToken, profile, done) => {
        try {
          let user = await User.findOne({ googleId: profile.id });
          if (!user) user = await User.findOne({ email: profile.emails?.[0].value });
          if (!user) {
            user = await User.create({
              name: profile.displayName,
              email: profile.emails?.[0].value,
              provider: 'google',
              googleId: profile.id,
              avatar: profile.photos?.[0].value || '',
            });
          } else if (!user.googleId) {
            user.googleId = profile.id;
            user.provider = 'google';
            await user.save();
          }
          return done(null, user);
        } catch (error) {
          return done(error as Error, false);
        }
      }
    )
  );
} else {
  passport.use(
    new GoogleStrategy(
      {
        clientID: 'dummy-client-id',
        clientSecret: 'dummy-client-secret',
        callbackURL: '/api/auth/google/callback',
      },
      (accessToken, refreshToken, profile, done) => {
        return done(null, false);
      }
    )
  );
  console.warn('⚠️ GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET সেট করা নেই');
}

const generateToken = (res: Response, userId: string) => {
  const token = jwt.sign({ id: userId }, jwtSecret, { expiresIn: '7d' });
  res.cookie('token', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  return token;
};

const protect = async (req: Request, res: Response, next: NextFunction) => {
  let token: string | undefined;
  if (req.headers.authorization?.startsWith('Bearer')) {
    token = req.headers.authorization.split(' ')[1];
  } else if (req.cookies?.token) {
    token = req.cookies.token;
  }
  if (!token) return res.status(401).json({ success: false, message: 'টোকেন পাওয়া যায়নি' });
  try {
    const decoded = jwt.verify(token, jwtSecret) as { id: string };
    const user = await User.findById(decoded.id).select('-password');
    if (!user) return res.status(401).json({ success: false, message: 'ইউজার পাওয়া যায়নি' });
    (req as any).user = user;
    next();
  } catch {
    return res.status(401).json({ success: false, message: 'টোকেন সঠিক নয়' });
  }
};

interface IResource extends mongoose.Document {
  title: string;
  shortDescription: string;
  fullDescription: string;
  subject: string;
  level: string;
  price: number;
  imageUrl: string;
  tags: string[];
  user: mongoose.Types.ObjectId;
  ratingAvg: number;
  ratingCount: number;
}

const resourceSchema = new mongoose.Schema<IResource>(
  {
    title: { type: String, required: true },
    shortDescription: { type: String, required: true },
    fullDescription: { type: String, required: true },
    subject: { type: String, required: true },
    level: { type: String, enum: ['Beginner', 'Intermediate', 'Advanced'], required: true },
    price: { type: Number, default: 0 },
    imageUrl: { type: String, default: '' },
    tags: [{ type: String }],
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    ratingAvg: { type: Number, default: 0 },
    ratingCount: { type: Number, default: 0 },
  },
  { timestamps: true }
);

const Resource = mongoose.model<IResource>('Resource', resourceSchema);

interface IReview extends mongoose.Document {
  resource: mongoose.Types.ObjectId;
  user: mongoose.Types.ObjectId;
  rating: number;
  comment: string;
}

const reviewSchema = new mongoose.Schema<IReview>(
  {
    resource: { type: mongoose.Schema.Types.ObjectId, ref: 'Resource', required: true },
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    rating: { type: Number, required: true, min: 1, max: 5 },
    comment: { type: String, required: true, trim: true },
  },
  { timestamps: true }
);
reviewSchema.index({ resource: 1, user: 1 }, { unique: true });
const Review = mongoose.model<IReview>('Review', reviewSchema);

const recalculateRating = async (resourceId: string) => {
  const stats = await Review.aggregate([
    { $match: { resource: new mongoose.Types.ObjectId(resourceId) } },
    { $group: { _id: '$resource', avg: { $avg: '$rating' }, count: { $sum: 1 } } },
  ]);
  await Resource.findByIdAndUpdate(resourceId, {
    ratingAvg: stats[0]?.avg ? Math.round(stats[0].avg * 10) / 10 : 0,
    ratingCount: stats[0]?.count || 0,
  });
};

interface IChatMessage {
  role: 'user' | 'assistant';
  content: string;
  createdAt: Date;
}

interface IChatConversation extends mongoose.Document {
  user: mongoose.Types.ObjectId;
  messages: IChatMessage[];
}

const chatConversationSchema = new mongoose.Schema<IChatConversation>(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    messages: [
      {
        role: { type: String, enum: ['user', 'assistant'], required: true },
        content: { type: String, required: true },
        createdAt: { type: Date, default: Date.now },
      },
    ],
  },
  { timestamps: true }
);
const ChatConversation = mongoose.model<IChatConversation>('ChatConversation', chatConversationSchema);

const registerSchema = z.object({
  name: z.string().min(2, 'নাম কমপক্ষে ২ অক্ষরের হতে হবে'),
  email: z.string().email('সঠিক ইমেইল দাও'),
  password: z.string().min(6, 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে'),
});

const loginSchema = z.object({
  email: z.string().email('সঠিক ইমেইল দাও'),
  password: z.string().min(1, 'পাসওয়ার্ড দিতে হবে'),
});

const resourceSchemaZod = z.object({
  title: z.string().min(3),
  shortDescription: z.string().min(10),
  fullDescription: z.string().min(20),
  subject: z.string().min(2),
  level: z.enum(['Beginner', 'Intermediate', 'Advanced']),
  price: z.number().min(0).optional(),
  imageUrl: z.string().url().optional().or(z.literal('')),
  tags: z.array(z.string()).optional(),
});

const reviewSchemaZod = z.object({
  rating: z.number().min(1).max(5),
  comment: z.string().min(3),
});

const asyncHandler =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<any>) =>
  (req: Request, res: Response, next: NextFunction) =>
    Promise.resolve(fn(req, res, next)).catch(next);

const dummyResources = [
  {
    title: 'সম্পূর্ণ JavaScript কোর্স',
    shortDescription: 'শূন্য থেকে JavaScript শিখুন',
    fullDescription: 'এই কোর্সে variables, functions, DOM, async/await সহ সব কিছু কভার করা হয়েছে।',
    subject: 'Web Development',
    level: 'Beginner',
    price: 0,
    imageUrl: 'https://images.unsplash.com/photo-1627398242454-45a1465c2479?w=400',
    tags: ['javascript', 'web', 'programming'],
  },
  {
    title: 'ডেটা স্ট্রাকচার ও অ্যালগরিদম',
    shortDescription: 'ইন্টারভিউ এর জন্য DSA শিখুন',
    fullDescription: 'Array, LinkedList, Tree, Graph সহ সব গুরুত্বপূর্ণ topic কভার করা আছে।',
    subject: 'Computer Science',
    level: 'Intermediate',
    price: 500,
    imageUrl: 'https://images.unsplash.com/photo-1516116216624-53e697fedbea?w=400',
    tags: ['dsa', 'algorithm', 'interview'],
  },
  {
    title: 'React.js মাস্টারক্লাস',
    shortDescription: 'Modern React শিখুন Hooks সহ',
    fullDescription: 'Components, Hooks, Context API, React Query দিয়ে প্রফেশনাল অ্যাপ বানানো শিখুন।',
    subject: 'Web Development',
    level: 'Advanced',
    price: 800,
    imageUrl: 'https://images.unsplash.com/photo-1633356122544-f134324a6cee?w=400',
    tags: ['react', 'frontend', 'javascript'],
  },
  {
    title: 'Python for Beginners',
    shortDescription: 'Python দিয়ে প্রোগ্রামিং শুরু করুন',
    fullDescription: 'Python এর basics থেকে শুরু করে OOP, file handling, এবং API integration পর্যন্ত শিখুন।',
    subject: 'Programming',
    level: 'Beginner',
    price: 300,
    imageUrl: 'https://images.unsplash.com/photo-1526379095098-d400fd0bf935?w=400',
    tags: ['python', 'programming', 'beginner'],
  },
  {
    title: 'Node.js ও Express API Development',
    shortDescription: 'Backend development শিখুন Node.js দিয়ে',
    fullDescription: 'REST API বানানো, MongoDB connect করা, JWT authentication সব কিছু এই কোর্সে আছে।',
    subject: 'Backend Development',
    level: 'Intermediate',
    price: 600,
    imageUrl: 'https://images.unsplash.com/photo-1558494949-ef010cbdcc31?w=400',
    tags: ['nodejs', 'express', 'backend', 'api'],
  },
  {
    title: 'UI/UX Design Fundamentals',
    shortDescription: 'Design এর মূল নীতি শিখুন',
    fullDescription: 'Figma ব্যবহার করে wireframe, prototype বানানো এবং user research এর পদ্ধতি শিখুন।',
    subject: 'Design',
    level: 'Beginner',
    price: 400,
    imageUrl: 'https://images.unsplash.com/photo-1561070791-2526d30994b5?w=400',
    tags: ['design', 'figma', 'ux', 'ui'],
  },
  {
    title: 'Machine Learning with Python',
    shortDescription: 'ML এর হাতেখড়ি Python দিয়ে',
    fullDescription: 'Scikit-learn, Pandas, NumPy ব্যবহার করে real-world ML projects বানানো শিখুন।',
    subject: 'Data Science',
    level: 'Advanced',
    price: 1000,
    imageUrl: 'https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=400',
    tags: ['ml', 'python', 'data-science', 'ai'],
  },
  {
    title: 'TypeScript Complete Guide',
    shortDescription: 'JavaScript কে TypeScript এ নিয়ে যান',
    fullDescription: 'Types, interfaces, generics, decorators সহ TypeScript এর সব গুরুত্বপূর্ণ বিষয় কভার করা হয়েছে।',
    subject: 'Web Development',
    level: 'Intermediate',
    price: 550,
    imageUrl: 'https://images.unsplash.com/photo-1516321318423-f06f85e504b3?w=400',
    tags: ['typescript', 'javascript', 'web'],
  },
];

app.get('/', (req: Request, res: Response) => {
  res.json({ success: true, message: 'API চলছে 🚀' });
});
app.post(
  '/api/auth/register',
  authLimiter,
  asyncHandler(async (req: Request, res: Response) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(parsed.error.issues[0].message, 400);
    const { name, email, password } = parsed.data;

    const userExists = await User.findOne({ email });
    if (userExists) throw new AppError('এই ইমেইল আগে থেকেই আছে', 400);

    const user = await User.create({ name, email, password });
    const token = generateToken(res, user.id);

    res.status(201).json({
      success: true,
      message: 'রেজিস্ট্রেশন সফল হয়েছে',
      data: { id: user.id, name: user.name, email: user.email, role: user.role },
      token,
    });
  })
);

app.post(
  '/api/auth/login',
  authLimiter,
  asyncHandler(async (req: Request, res: Response) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(parsed.error.issues[0].message, 400);
    const { email, password } = parsed.data;

    const user = await User.findOne({ email }).select('+password');
    if (!user || !(await user.comparePassword(password))) {
      throw new AppError('ইমেইল অথবা পাসওয়ার্ড ভুল', 401);
    }

    const token = generateToken(res, user.id);
    res.json({
      success: true,
      message: 'লগইন সফল হয়েছে',
      data: { id: user.id, name: user.name, email: user.email, role: user.role },
      token,
    });
  })
);

const DEMO_EMAIL = 'demo@example.com';
const DEMO_PASSWORD = 'demo1234';

const ensureDemoUser = async () => {
  const exists = await User.findOne({ email: DEMO_EMAIL });
  if (!exists) {
    await User.create({ name: 'Demo User', email: DEMO_EMAIL, password: DEMO_PASSWORD });
    console.log('👤 Demo user তৈরি হয়েছে:', DEMO_EMAIL);
  }
};

app.post(
  '/api/auth/demo-login',
  asyncHandler(async (req: Request, res: Response) => {
    await ensureDemoUser();
    const user = await User.findOne({ email: DEMO_EMAIL }).select('+password');
    const token = generateToken(res, user!.id);
    res.json({
      success: true,
      message: 'ডেমো লগইন সফল হয়েছে',
      data: { id: user!.id, name: user!.name, email: user!.email, role: user!.role },
      token,
      demoCredentials: { email: DEMO_EMAIL, password: DEMO_PASSWORD },
    });
  })
);

app.get('/api/auth/google', (req: Request, res: Response, next: NextFunction) => {
  console.log("Hitting /api/auth/google");
  console.log("GOOGLE_CLIENT_ID:", process.env.GOOGLE_CLIENT_ID);
  
  if (!process.env.GOOGLE_CLIENT_ID?.trim() || !process.env.GOOGLE_CLIENT_SECRET?.trim()) {
    console.log("Redirecting to login because missing credentials");
    return res.redirect(`${process.env.CLIENT_URL || 'http://localhost:3000'}/login?error=google_not_configured`);
  }
  
  console.log("Attempting passport authenticate");
  passport.authenticate('google', { scope: ['profile', 'email'], session: false })(req, res, next);
});

app.get(
  '/api/auth/google/callback',
  (req: Request, res: Response, next: NextFunction) => {
    if (!process.env.GOOGLE_CLIENT_ID?.trim() || !process.env.GOOGLE_CLIENT_SECRET?.trim()) {
      return res.redirect(`${process.env.CLIENT_URL || 'http://localhost:3000'}/login?error=google_not_configured`);
    }
    passport.authenticate('google', { session: false, failureRedirect: '/login' })(req, res, next);
  },
  (req: Request, res: Response) => {
    const user = (req as any).user as IUser;
    const token = generateToken(res, (user as any).id);
    res.redirect(`${process.env.CLIENT_URL || 'http://localhost:3000'}/auth/success?token=${token}`);
  }
);

app.post('/api/auth/logout', protect, (req: Request, res: Response) => {
  res.cookie('token', '', { httpOnly: true, expires: new Date(0) });
  res.json({ success: true, message: 'লগআউট সফল হয়েছে' });
});

app.get('/api/auth/me', protect, (req: Request, res: Response) => {
  res.json({ success: true, data: (req as any).user });
});
app.get(
  '/api/seed',
  asyncHandler(async (req: Request, res: Response) => {
    await ensureDemoUser();
    const demoUser = await User.findOne({ email: DEMO_EMAIL });
    await Resource.deleteMany({});
    const withOwner = dummyResources.map((r) => ({ ...r, user: demoUser!._id }));
    const inserted = await Resource.insertMany(withOwner);
    res.json({ success: true, message: `${inserted.length} টা resource insert হয়েছে`, data: inserted });
  })
);


app.get(
  '/api/resources',
  asyncHandler(async (req: Request, res: Response) => {
    const { search, subject, level, minPrice, maxPrice, sort, page = '1', limit = '8' } = req.query;
    const query: any = {};

    if (search) {
      query.$or = [
        { title: { $regex: search as string, $options: 'i' } },
        { subject: { $regex: search as string, $options: 'i' } },
      ];
    }
    if (subject) query.subject = subject;
    if (level) query.level = level;
    if (minPrice || maxPrice) {
      query.price = {};
      if (minPrice) query.price.$gte = Number(minPrice);
      if (maxPrice) query.price.$lte = Number(maxPrice);
    }

    let sortOption: any = { createdAt: -1 };
    if (sort === 'price_asc') sortOption = { price: 1 };
    if (sort === 'price_desc') sortOption = { price: -1 };
    if (sort === 'rating') sortOption = { ratingAvg: -1 };
    if (sort === 'oldest') sortOption = { createdAt: 1 };

    const pageNum = Math.max(1, parseInt(page as string));
    const limitNum = Math.max(1, parseInt(limit as string));
    const skip = (pageNum - 1) * limitNum;

    const [resources, total] = await Promise.all([
      Resource.find(query).sort(sortOption).skip(skip).limit(limitNum).populate('user', 'name email'),
      Resource.countDocuments(query),
    ]);

    res.json({
      success: true,
      count: resources.length,
      total,
      page: pageNum,
      totalPages: Math.ceil(total / limitNum),
      data: resources,
    });
  })
);

app.get(
  '/api/resources/my',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const resources = await Resource.find({ user: (req as any).user._id }).sort({ createdAt: -1 });
    res.json({ success: true, count: resources.length, data: resources });
  })
);

app.get(
  '/api/resources/:id',
  asyncHandler(async (req: Request, res: Response) => {
    const resource = await Resource.findById(req.params.id).populate('user', 'name email avatar');
    if (!resource) throw new AppError('Resource পাওয়া যায়নি', 404);
    res.json({ success: true, data: resource });
  })
);

app.post(
  '/api/resources',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const parsed = resourceSchemaZod.safeParse(req.body);
    if (!parsed.success) throw new AppError(parsed.error.issues[0].message, 400);
    const resource = await Resource.create({ ...parsed.data, user: (req as any).user._id });
    res.status(201).json({ success: true, message: 'Resource যোগ হয়েছে', data: resource });
  })
);

app.put(
  '/api/resources/:id',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const resource = await Resource.findById(req.params.id);
    if (!resource) throw new AppError('Resource পাওয়া যায়নি', 404);
    if (resource.user.toString() !== (req as any).user._id.toString()) {
      throw new AppError('এই resource এডিট করার অনুমতি নেই', 403);
    }
    const parsed = resourceSchemaZod.partial().safeParse(req.body);
    if (!parsed.success) throw new AppError(parsed.error.issues[0].message, 400);
    Object.assign(resource, parsed.data);
    await resource.save();
    res.json({ success: true, message: 'Resource আপডেট হয়েছে', data: resource });
  })
);

app.delete(
  '/api/resources/:id',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const resource = await Resource.findById(req.params.id);
    if (!resource) throw new AppError('Resource পাওয়া যায়নি', 404);
    if (resource.user.toString() !== (req as any).user._id.toString()) {
      throw new AppError('এই resource ডিলিট করার অনুমতি নেই', 403);
    }
    await resource.deleteOne();
    await Review.deleteMany({ resource: resource._id });
    res.json({ success: true, message: 'Resource ডিলিট হয়েছে' });
  })
);

app.get(
  '/api/reviews/:resourceId',
  asyncHandler(async (req: Request, res: Response) => {
    const reviews = await Review.find({ resource: req.params.resourceId as string })
      .populate('user', 'name avatar')
      .sort({ createdAt: -1 });
    res.json({ success: true, count: reviews.length, data: reviews });
  })
);

app.post(
  '/api/reviews/:resourceId',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const parsed = reviewSchemaZod.safeParse(req.body);
    if (!parsed.success) throw new AppError(parsed.error.issues[0].message, 400);

    const resourceId = req.params.resourceId as string;
    const resource = await Resource.findById(resourceId);
    if (!resource) throw new AppError('Resource পাওয়া যায়নি', 404);

    const alreadyReviewed = await Review.findOne({ resource: resourceId, user: (req as any).user._id });
    if (alreadyReviewed) throw new AppError('তুমি ইতিমধ্যে এই resource এ review দিয়েছো', 400);

    const review = await Review.create({
      resource: new mongoose.Types.ObjectId(resourceId),
      user: (req as any).user._id,
      rating: parsed.data.rating,
      comment: parsed.data.comment,
    });

    await recalculateRating(resourceId);
    res.status(201).json({ success: true, message: 'Review যোগ হয়েছে', data: review });
  })
);
app.post(
  '/api/ai/chat',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const { message, conversationId } = req.body;
    if (!message || typeof message !== 'string') throw new AppError('message পাঠাতে হবে', 400);

    let conversation = conversationId
      ? await ChatConversation.findOne({ _id: conversationId, user: (req as any).user._id })
      : null;

    if (!conversation) {
      conversation = await ChatConversation.create({ user: (req as any).user._id, messages: [] });
    }

    conversation.messages.push({ role: 'user', content: message, createdAt: new Date() });

    const apiKey = process.env.ANTHROPIC_API_KEY;
    let assistantReply = 'AI service কনফিগার করা নেই। .env এ ANTHROPIC_API_KEY বসাও।';

    if (apiKey) {
      const response = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: 'claude-sonnet-4-6',
          max_tokens: 500,
          system: 'তুমি একটা লার্নিং resource marketplace এর সহায়ক AI assistant। ইউজারকে resource খুঁজতে, তুলনা করতে, এবং প্রশ্নের উত্তর দিতে সাহায্য করো।',
          messages: conversation.messages.map((m) => ({ role: m.role, content: m.content })),
        }),
      });
      const data: any = await response.json();
      assistantReply = data?.content?.[0]?.text || 'দুঃখিত, উত্তর তৈরি করা যায়নি।';
    }

    conversation.messages.push({ role: 'assistant', content: assistantReply, createdAt: new Date() });
    await conversation.save();

    res.json({
      success: true,
      data: { conversationId: conversation._id, reply: assistantReply, messages: conversation.messages },
    });
  })
);

app.get(
  '/api/ai/chat/:conversationId',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const conversation = await ChatConversation.findOne({
      _id: req.params.conversationId,
      user: (req as any).user._id,
    });
    if (!conversation) throw new AppError('কথোপকথন পাওয়া যায়নি', 404);
    res.json({ success: true, data: conversation });
  })
);

app.get(
  '/api/ai/chat',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const conversations = await ChatConversation.find({ user: (req as any).user._id }).sort({ updatedAt: -1 });
    res.json({ success: true, count: conversations.length, data: conversations });
  })
);
app.post(
  '/api/ai/generate-description',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const { title, subject, level } = req.body;
    if (!title || !subject || !level) throw new AppError('title, subject এবং level পাঠাতে হবে', 400);

    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) throw new AppError('AI service কনফিগার করা নেই', 500);

    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        max_tokens: 800,
        messages: [
          {
            role: 'user',
            content: `তুমি একটা learning resource marketplace এর content writer। নিচের তথ্য দিয়ে একটা আকর্ষণীয় resource description লেখো।\n\nTitle: ${title}\nSubject: ${subject}\nLevel: ${level}\n\nRequirements:\n- ২-৩ paragraph লেখো\n- কী কী শেখা যাবে সেটা উল্লেখ করো\n- কাদের জন্য উপযুক্ত সেটা বলো\n- শুধু description লেখো, কোনো heading দেওয়ার দরকার নেই`,
          },
        ],
      }),
    });

    const data: any = await response.json();
    const generatedDescription = data?.content?.[0]?.text;
    if (!generatedDescription) throw new AppError('Description generate করা যায়নি', 500);

    res.json({ success: true, data: { description: generatedDescription } });
  })
);
app.get(
  '/api/ai/recommendations',
  protect,
  asyncHandler(async (req: Request, res: Response) => {
    const userId = (req as any).user._id;

    const userReviews = await Review.find({ user: userId })
      .populate('resource', 'subject level tags')
      .sort({ createdAt: -1 })
      .limit(5);

    const preferredSubjects = [...new Set(userReviews.map((r: any) => r.resource?.subject).filter(Boolean))];
    const preferredLevels = [...new Set(userReviews.map((r: any) => r.resource?.level).filter(Boolean))];
    const reviewedIds = userReviews.map((r: any) => r.resource?._id);

    let recommendations;

    if (preferredSubjects.length > 0) {
      recommendations = await Resource.find({
        _id: { $nin: reviewedIds },
        $or: [
          { subject: { $in: preferredSubjects } },
          { level: { $in: preferredLevels } },
        ],
      })
        .sort({ ratingAvg: -1 })
        .limit(6)
        .populate('user', 'name');
    } else {
      recommendations = await Resource.find()
        .sort({ ratingAvg: -1, ratingCount: -1 })
        .limit(6)
        .populate('user', 'name');
    }

    const apiKey = process.env.ANTHROPIC_API_KEY;
    let aiReason = 'আপনার পছন্দ এবং রেটিং এর উপর ভিত্তি করে এই resources গুলো সাজেস্ট করা হয়েছে।';

    if (apiKey && preferredSubjects.length > 0) {
      const response = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: 'claude-sonnet-4-6',
          max_tokens: 200,
          messages: [
            {
              role: 'user',
              content: `একজন learner এর পছন্দের subject: ${preferredSubjects.join(', ')} এবং level: ${preferredLevels.join(', ')}। তাদের জন্য কেন এই ধরনের resources recommend করা হচ্ছে সেটা ১-২ বাক্যে বাংলায় বলো।`,
            },
          ],
        }),
      });
      const data: any = await response.json();
      aiReason = data?.content?.[0]?.text || aiReason;
    }

    res.json({
      success: true,
      data: {
        recommendations,
        reason: aiReason,
        basedOn: preferredSubjects.length > 0 ? 'your_history' : 'top_rated',
      },
    });
  })
);
app.use((req: Request, res: Response) => {
  res.status(404).json({ success: false, message: 'এই route টি পাওয়া যায়নি' });
});
app.use((err: any, req: Request, res: Response, next: NextFunction) => {
  console.error('❌ Error:', err.message);
  const statusCode = err instanceof AppError ? err.statusCode : err.statusCode || 500;
  const message = err.message || 'সার্ভারে একটা সমস্যা হয়েছে';
  if (err.code === 11000) {
    return res.status(400).json({ success: false, message: 'এই ডেটা আগে থেকেই আছে (duplicate)' });
  }
  res.status(statusCode).json({ success: false, message });
});
mongoose
  .connect(mongoUri, { serverSelectionTimeoutMS: 15000 })
  .then(() => {
    console.log('✅ MongoDB কানেক্ট হয়েছে');
    app.listen(port, () => {
      console.log(`🚀 Server is Running: ${port}`);
    });
  })
  .catch((err) => {
    console.error('❌ MongoDB connection failed:', err.message);
    process.exit(1);
  });