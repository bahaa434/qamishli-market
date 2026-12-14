require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const path = require('path');

const app = express();
const isProd = process.env.NODE_ENV === 'production';
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error('Set SESSION_SECRET (32+ characters) in .env before starting.'); process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12 || process.env.ADMIN_PASSWORD.startsWith('replace-')) {
  console.error('Set a strong ADMIN_PASSWORD (12+ characters) in .env before starting.'); process.exit(1);
}
const db = new Database(path.join(__dirname, 'qamishli-market.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, category TEXT NOT NULL,
 price REAL NOT NULL CHECK(price >= 0), city TEXT NOT NULL DEFAULT 'قامشلي',
 description TEXT DEFAULT '', image_url TEXT DEFAULT '', merchant_name TEXT DEFAULT '',
 active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS merchant_applications (
 id INTEGER PRIMARY KEY AUTOINCREMENT, shop_name TEXT NOT NULL, owner_name TEXT NOT NULL,
 phone TEXT NOT NULL, city TEXT NOT NULL, category TEXT DEFAULT '', notes TEXT DEFAULT '',
 status TEXT NOT NULL DEFAULT 'pending', subscription_expires_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT, customer_name TEXT NOT NULL, phone TEXT NOT NULL,
 city TEXT NOT NULL, address TEXT NOT NULL, items_json TEXT NOT NULL,
 total REAL NOT NULL CHECK(total >= 0), status TEXT NOT NULL DEFAULT 'new',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT OR IGNORE INTO settings(key,value) VALUES ('commission_percent','3');
INSERT OR IGNORE INTO settings(key,value) VALUES ('subscription_usd','5');
INSERT OR IGNORE INTO settings(key,value) VALUES ('usd_syp_rate','0');
CREATE TABLE IF NOT EXISTS subscription_payments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, application_id INTEGER, shop_name TEXT NOT NULL,
 owner_name TEXT NOT NULL, phone TEXT NOT NULL, amount_usd REAL NOT NULL DEFAULT 5,
 exchange_rate REAL NOT NULL, amount_syp REAL NOT NULL, transaction_ref TEXT NOT NULL,
 receipt_data_url TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT,
 FOREIGN KEY(application_id) REFERENCES merchant_applications(id)
);
`);
try { db.exec('ALTER TABLE merchant_applications ADD COLUMN subscription_expires_at TEXT'); } catch (e) { if (!String(e.message).includes('duplicate column')) throw e; }
const adminHash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '5mb' }));
app.use(session({
 store: new SQLiteStore({ db: 'sessions.sqlite', dir: __dirname }),
 name: 'qm.sid', secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 8 * 60 * 60 * 1000 }
}));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false });
const requireAdmin = (req,res,next) => req.session.admin ? next() : res.status(401).json({error:'يلزم تسجيل دخول المدير'});
app.use('/api', (req,res,next) => { res.set('Cache-Control','no-store'); next(); });
app.get('/api/health', (req,res) => res.json({ok:true, service:'Qamishli Market API'}));
app.get('/api/subscription/config', (req,res) => {
 const get=k=>db.prepare('SELECT value FROM settings WHERE key=?').get(k)?.value;
 res.json({amount_usd:Number(get('subscription_usd')||5),usd_syp_rate:Number(get('usd_syp_rate')||0),payment_id:'44e266fc9be5fbb0b19af24250b5e016',payment_method:'Sham Cash'});
});
app.post('/api/subscription/payments', (req,res) => {
 const {application_id,shop_name,owner_name,phone,transaction_ref,receipt_data_url}=req.body||{};
 const rate=Number(db.prepare("SELECT value FROM settings WHERE key='usd_syp_rate'").get()?.value||0);
 if(!shop_name||!owner_name||!phone||!transaction_ref||!receipt_data_url) return res.status(400).json({error:'أكمل بيانات المتجر ورقم الحوالة وأرفق صورة الإيصال'});
 if(!Number.isFinite(rate)||rate<=0) return res.status(400).json({error:'سعر الصرف غير مضبوط حالياً. يرجى التواصل مع إدارة المنصة.'});
 if(typeof receipt_data_url!=='string'||!/^data:image\/(png|jpeg|webp);base64,/.test(receipt_data_url)||receipt_data_url.length>4_200_000) return res.status(400).json({error:'صورة الإيصال غير صالحة أو أكبر من 3 ميغابايت'});
 const amountUsd=5, amountSyp=Math.round(amountUsd*rate);
 const info=db.prepare(`INSERT INTO subscription_payments(application_id,shop_name,owner_name,phone,amount_usd,exchange_rate,amount_syp,transaction_ref,receipt_data_url) VALUES(?,?,?,?,?,?,?,?,?)`).run(Number(application_id)||null,...[shop_name,owner_name,phone].map(v=>String(v).trim().slice(0,180)),amountUsd,rate,amountSyp,String(transaction_ref).trim().slice(0,120),receipt_data_url);
 res.status(201).json({ok:true,id:info.lastInsertRowid,amount_usd:amountUsd,amount_syp:amountSyp,message:'تم إرسال إثبات الدفع للمراجعة. لا يتفعل الاشتراك قبل التحقق من وصول الحوالة.'});
});
app.get('/api/products', (req,res) => {
 const {category,city,q} = req.query; let sql='SELECT id,name,category,price,city,description,image_url,merchant_name FROM products WHERE active=1'; const args=[];
 if(category){sql+=' AND category=?';args.push(String(category).slice(0,80));}
 if(city){sql+=' AND city=?';args.push(String(city).slice(0,80));}
 if(q){sql+=' AND name LIKE ?';args.push('%'+String(q).slice(0,80)+'%');}
 res.json(db.prepare(sql+' ORDER BY id DESC LIMIT 200').all(...args));
});
app.post('/api/merchant-applications', (req,res) => {
 const {shop_name,owner_name,phone,city,category='',notes=''}=req.body||{};
 if(!shop_name||!owner_name||!phone||!city) return res.status(400).json({error:'يرجى تعبئة اسم المتجر والمالك والهاتف والمنطقة'});
 const info=db.prepare('INSERT INTO merchant_applications(shop_name,owner_name,phone,city,category,notes) VALUES(?,?,?,?,?,?)').run(...[shop_name,owner_name,phone,city,category,notes].map(v=>String(v).slice(0,500)));
 res.status(201).json({ok:true,id:info.lastInsertRowid,message:'تم استلام طلب الانضمام'});
});
app.post('/api/orders', (req,res) => {
 const {customer_name,phone,city,address,items}=req.body||{};
 if(!customer_name||!phone||!city||!address||!Array.isArray(items)||!items.length) return res.status(400).json({error:'بيانات الطلب غير مكتملة'});
 if(items.length>30) return res.status(400).json({error:'عدد المنتجات في الطلب كبير'});
 const normalized=[]; let total=0;
 for(const item of items){
  const id=Number(item?.product_id), quantity=Number(item?.quantity);
  if(!Number.isSafeInteger(id)||id<1||!Number.isSafeInteger(quantity)||quantity<1||quantity>50) return res.status(400).json({error:'بيانات المنتجات غير صالحة'});
  const product=db.prepare('SELECT id,name,price,city,merchant_name FROM products WHERE id=? AND active=1').get(id);
  if(!product) return res.status(400).json({error:'أحد المنتجات لم يعد متاحاً'});
  total+=product.price*quantity;
  normalized.push({product_id:product.id,name:product.name,unit_price:product.price,quantity,merchant_name:product.merchant_name});
 }
 if(!Number.isFinite(total)||total<=0) return res.status(400).json({error:'قيمة الطلب غير صالحة'});
 const info=db.prepare('INSERT INTO orders(customer_name,phone,city,address,items_json,total) VALUES(?,?,?,?,?,?)').run(...[customer_name,phone,city,address].map(v=>String(v).trim().slice(0,500)),JSON.stringify(normalized),total);
 res.status(201).json({ok:true,order_id:info.lastInsertRowid,total,message:'تم استلام الطلب وسيتم التواصل لتأكيده'});
});
app.post('/api/admin/login', loginLimiter, (req,res) => {
 const {username,password}=req.body||{};
 if(username!==process.env.ADMIN_USERNAME || typeof password!=='string' || !bcrypt.compareSync(password,adminHash)) return res.status(401).json({error:'اسم المستخدم أو كلمة المرور غير صحيحة'});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:'تعذر بدء الجلسة'});req.session.admin=true;req.session.save(()=>res.json({ok:true}));});
});
app.post('/api/admin/logout', requireAdmin, (req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/admin/me', requireAdmin, (req,res)=>res.json({authenticated:true}));
app.get('/api/admin/summary', requireAdmin, (req,res)=>{
 const sales=db.prepare("SELECT COALESCE(SUM(total),0) total, COUNT(*) count FROM orders WHERE status='completed'").get();
 const pending=db.prepare("SELECT COUNT(*) count FROM orders WHERE status IN ('new','confirmed','preparing','shipping')").get();
 const merchants=db.prepare("SELECT COUNT(*) count FROM merchant_applications WHERE status='approved'").get();
 const applications=db.prepare("SELECT COUNT(*) count FROM merchant_applications WHERE status='pending'").get();
 const commission=Number(db.prepare("SELECT value FROM settings WHERE key='commission_percent'").get().value);
 res.json({completed_sales:sales.total,completed_orders:sales.count,pending_orders:pending.count,approved_merchants:merchants.count,pending_applications:applications.count,commission_percent:commission,earned_commission:sales.total*commission/100});
});
app.get('/api/admin/subscription-payments',requireAdmin,(req,res)=>res.json(db.prepare('SELECT id,application_id,shop_name,owner_name,phone,amount_usd,exchange_rate,amount_syp,transaction_ref,status,created_at,receipt_data_url FROM subscription_payments ORDER BY id DESC LIMIT 200').all()));
app.patch('/api/admin/subscription-payments/:id',requireAdmin,(req,res)=>{
 const {status}=req.body||{}; if(!['approved','rejected'].includes(status)) return res.status(400).json({error:'حالة مراجعة غير صالحة'});
 const payment=db.prepare('SELECT * FROM subscription_payments WHERE id=?').get(Number(req.params.id)); if(!payment) return res.status(404).json({error:'الدفعة غير موجودة'});
 if(payment.status!=='pending') return res.status(409).json({error:'تمت مراجعة هذه الدفعة مسبقاً'});
 const tx=db.transaction(()=>{
  db.prepare('UPDATE subscription_payments SET status=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?').run(status,payment.id);
  if(status==='approved') {
   const expires=new Date(Date.now()+30*24*60*60*1000).toISOString();
   if(payment.application_id) db.prepare("UPDATE merchant_applications SET status='approved',subscription_expires_at=? WHERE id=?").run(expires,payment.application_id);
   else db.prepare("UPDATE merchant_applications SET status='approved',subscription_expires_at=? WHERE phone=? AND shop_name=?").run(expires,payment.phone,payment.shop_name);
  }
 }); tx(); res.json({ok:true,status});
});
app.get('/api/admin/subscription-settings',requireAdmin,(req,res)=>{
 const get=k=>db.prepare('SELECT value FROM settings WHERE key=?').get(k)?.value;
 res.json({subscription_usd:Number(get('subscription_usd')||5),usd_syp_rate:Number(get('usd_syp_rate')||0)});
});
app.put('/api/admin/subscription-settings',requireAdmin,(req,res)=>{
 const rate=Number(req.body?.usd_syp_rate); if(!Number.isFinite(rate)||rate<0||rate>100000000) return res.status(400).json({error:'أدخل سعر صرف صحيحاً'});
 db.prepare("INSERT INTO settings(key,value) VALUES('usd_syp_rate',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(String(rate)); res.json({ok:true,usd_syp_rate:rate});
});
app.get('/api/admin/products', requireAdmin,(req,res)=>res.json(db.prepare('SELECT * FROM products ORDER BY id DESC').all()));
app.post('/api/admin/products', requireAdmin,(req,res)=>{
 const {name,category,price,city='قامشلي',description='',image_url='',merchant_name=''}=req.body||{};
 if(!name||!category||!Number.isFinite(Number(price))||Number(price)<=0||Number(price)>1000000000)return res.status(400).json({error:'اسم المنتج والقسم والسعر الصحيح مطلوبة'});
 const info=db.prepare('INSERT INTO products(name,category,price,city,description,image_url,merchant_name) VALUES(?,?,?,?,?,?,?)').run(...[name,category,Number(price),city,description,image_url,merchant_name].map(v=>String(v).slice(0,1500)));
 res.status(201).json({ok:true,id:info.lastInsertRowid});
});
app.patch('/api/admin/products/:id',requireAdmin,(req,res)=>{
 const {active}=req.body||{}; if(![0,1,false,true].includes(active))return res.status(400).json({error:'قيمة الحالة غير صالحة'});
 const r=db.prepare('UPDATE products SET active=? WHERE id=?').run(active?1:0,Number(req.params.id));res.json({ok:r.changes>0});
});
app.get('/api/admin/applications',requireAdmin,(req,res)=>res.json(db.prepare('SELECT * FROM merchant_applications ORDER BY id DESC LIMIT 300').all()));
app.patch('/api/admin/applications/:id',requireAdmin,(req,res)=>{
 const {status}=req.body||{};if(!['approved','rejected','pending'].includes(status))return res.status(400).json({error:'حالة غير صالحة'});
 const r=db.prepare('UPDATE merchant_applications SET status=? WHERE id=?').run(status,Number(req.params.id));res.json({ok:r.changes>0});
});
app.get('/api/admin/orders',requireAdmin,(req,res)=>res.json(db.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 500').all().map(o=>({...o,items:JSON.parse(o.items_json)}))));
app.patch('/api/admin/orders/:id',requireAdmin,(req,res)=>{
 const {status}=req.body||{};if(!['new','confirmed','preparing','shipping','completed','cancelled','returned'].includes(status))return res.status(400).json({error:'حالة طلب غير صالحة'});
 const r=db.prepare('UPDATE orders SET status=? WHERE id=?').run(status,Number(req.params.id));res.json({ok:r.changes>0});
});
app.put('/api/admin/settings/commission',requireAdmin,(req,res)=>{
 const n=Number(req.body?.commission_percent);if(!Number.isFinite(n)||n<0||n>30)return res.status(400).json({error:'العمولة يجب أن تكون بين 0 و30 بالمئة'});
 db.prepare("INSERT INTO settings(key,value) VALUES('commission_percent',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(String(n));res.json({ok:true,commission_percent:n});
});
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
const port=Number(process.env.PORT)||3000;
app.listen(port,()=>console.log(`Qamishli Market running on port ${port}`));
