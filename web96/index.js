const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');

const app = express();
app.use(express.json());

mongoose
  .connect('mongodb://localhost:27017/mern_midterm')
  .then(() => console.log('✅ Kết nối MongoDB thành công'))
  .catch((err) => console.error('❌ Lỗi kết nốnode index.jsi MongoDB:', err.message));

const userSchema = new mongoose.Schema({
  userName: { type: String, required: true },
  email:    { type: String, required: true, unique: true },
  password: { type: String, required: true },
  apiKeyToken: { type: String, default: null },
});

const postSchema = new mongoose.Schema(
  {
    userId:  { type: String, required: true },
    content: { type: String, required: true },
  },
  { timestamps: true } 
);

const User = mongoose.model('User', userSchema);
const Post = mongoose.model('Post', postSchema);

const authenticate = async (req, res, next) => {
  const { apiKey } = req.query;

  if (!apiKey) {
    return res.status(401).json({ success: false, message: 'Không có apiKey.' });
  }

  const match = apiKey.match(/^mern-\$(.+?)\$-\$(.+?)\$-\$(.+?)\$$/);
  if (!match) {
    return res.status(401).json({ success: false, message: 'apiKey không đúng định dạng.' });
  }

  const [, userId, email, randomString] = match;

  try {
    const user = await User.findOne({ _id: userId, email });
    if (!user || user.apiKeyToken !== randomString) {
      return res.status(401).json({ success: false, message: 'apiKey không hợp lệ.' });
    }
    req.userId = userId;
    next();
  } catch (err) {
    return res.status(401).json({ success: false, message: 'apiKey không xác thực được.' });
  }
};


app.post('/users/register', async (req, res) => {
  const { userName, email, password } = req.body;

  if (!userName || !email || !password) {
    return res.status(400).json({ success: false, message: 'userName, email, password là bắt buộc.' });
  }

  try {
    const existed = await User.findOne({ email });
    if (existed) {
      return res.status(400).json({ success: false, message: 'Email đã được sử dụng.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await User.create({ userName, email, password: hashedPassword });

    res.status(201).json({
      success: true,
      message: 'Đăng ký thành công.',
      data: { _id: user._id, userName: user.userName, email: user.email },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Lỗi server.', error: err.message });
  }
});


app.post('/users/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ success: false, message: 'email và password là bắt buộc.' });
  }

  try {
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không đúng.' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không đúng.' });
    }


    const randomString = uuidv4();
    user.apiKeyToken = randomString;
    await user.save();

    const apiKey = `mern-$${user._id}$-$${user.email}$-$${randomString}$`;

    res.status(200).json({
      success: true,
      message: 'Đăng nhập thành công.',
      data: { apiKey },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Lỗi server.', error: err.message });
  }
});


app.post('/posts', authenticate, async (req, res) => {
  const { userId, content } = req.body;

  if (!userId || !content) {
    return res.status(400).json({ success: false, message: 'userId và content là bắt buộc.' });
  }

  if (userId !== req.userId) {
    return res.status(403).json({ success: false, message: 'userId không khớp tài khoản đang đăng nhập.' });
  }

  try {
    const post = await Post.create({ userId, content });
    res.status(201).json({ success: true, message: 'Tạo bài post thành công.', data: post });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Lỗi server.', error: err.message });
  }
});


app.put('/posts/:id', authenticate, async (req, res) => {
  const { id } = req.params;
  const { content } = req.body;

  try {
    const post = await Post.findById(id);

    if (!post) {
      return res.status(404).json({ success: false, message: 'Không tìm thấy bài post.' });
    }

    if (post.userId !== req.userId) {
      return res.status(403).json({ success: false, message: 'Bạn không có quyền cập nhật bài post này.' });
    }

    if (content) post.content = content;
    await post.save();

    res.status(200).json({ success: true, message: 'Cập nhật thành công.', data: post });
  } catch (err) {
    if (err.name === 'CastError') {
      return res.status(400).json({ success: false, message: 'id bài post không hợp lệ.' });
    }
    res.status(500).json({ success: false, message: 'Lỗi server.', error: err.message });
  }
});

app.listen(3000, () => {
  console.log('🚀 Server đang chạy tại http://localhost:3000');
});
