'use strict';
const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');
const Stripe = require('stripe');
const path = require('path');
const app = express();
const port = process.env.PORT || 3000;
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((_req,res,next)=>{res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');res.setHeader('X-Frame-Options','DENY');next();});

const stripeKey = process.env.STRIPE_SECRET_KEY || '';
if (stripeKey && !stripeKey.startsWith('sk_test_')) { console.error('Staging accepts Stripe test keys only.'); process.exit(1); }
const stripe = stripeKey ? new Stripe(stripeKey) : null;
const pool = new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:undefined,max:5,connectionTimeoutMillis:10000});
const schema = [
"CREATE TABLE IF NOT EXISTS quotes (id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL,phone TEXT NOT NULL,email TEXT NOT NULL,project TEXT NOT NULL,pieces INTEGER NOT NULL CHECK(pieces>0),location TEXT NOT NULL,preferred_date DATE,preferred_window TEXT,brand TEXT,details TEXT NOT NULL,estimate TEXT,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','invoiced','paid','declined')),final_amount_cents INTEGER,stripe_customer_id TEXT,stripe_invoice_id TEXT UNIQUE,invoice_url TEXT,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
"CREATE INDEX IF NOT EXISTS quotes_status_created_idx ON quotes(status,created_at DESC)",
"CREATE TABLE IF NOT EXISTS stripe_events(event_id TEXT PRIMARY KEY,received_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"
].join(';');
let schemaPromise;
async function ensureDb(){if(!process.env.DATABASE_URL)throw new Error('DATABASE_URL not configured');if(!schemaPromise)schemaPromise=pool.query(schema).catch(e=>{schemaPromise=null;throw e});await schemaPromise;}
const attempts=new Map();
function limited(key,max,ms){const now=Date.now(),old=attempts.get(key);if(!old||now-old.start>=ms){attempts.set(key,{count:1,start:now});return false;}old.count++;return old.count>max;}
function hmac(v){return crypto.createHmac('sha256',process.env.SESSION_SECRET||'missing').update(v).digest('hex');}
function equal(a,b){const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&crypto.timingSafeEqual(x,y);}
function cookies(header){const out={};for(const p of String(header||'').split(';')){const i=p.indexOf('=');if(i<1)continue;try{out[p.slice(0,i).trim()]=decodeURIComponent(p.slice(i+1).trim());}catch{}}return out;}
app.use((req,_res,next)=>{req.cookies=cookies(req.headers.cookie);next();});
function sameOrigin(req,res,next){if(process.env.NODE_ENV!=='production')return next();try{if(!req.get('origin')||new URL(req.get('origin')).origin!==new URL(process.env.PUBLIC_BASE_URL).origin)return res.status(403).json({error:'Request origin could not be verified.'});next();}catch{return res.status(503).json({error:'PUBLIC_BASE_URL is not configured.'});}}
function owner(req,res,next){const p=(req.cookies.cp_admin||'').split('.');if(p.length!==2||!/^\d+$/.test(p[0])||Number(p[0])<Date.now()||!equal(p[1],hmac(p[0])))return res.status(401).json({error:'Please sign in again.'});next();}

app.post('/api/stripe/webhook',express.raw({type:'application/json',limit:'1mb'}),async(req,res)=>{
 if(!stripe||!process.env.STRIPE_WEBHOOK_SECRET)return res.status(503).send('Stripe test webhook not configured.');
 let event;try{event=stripe.webhooks.constructEvent(req.body,req.get('stripe-signature'),process.env.STRIPE_WEBHOOK_SECRET);}catch{return res.status(400).send('Invalid webhook signature.');}
 let c;try{await ensureDb();c=await pool.connect();await c.query('BEGIN');
 const inserted=await c.query('INSERT INTO stripe_events(event_id) VALUES($1) ON CONFLICT DO NOTHING RETURNING event_id',[event.id]);
 if(!inserted.rowCount){await c.query('COMMIT');return res.json({received:true,duplicate:true});}
 if(event.type==='invoice.paid')await c.query("UPDATE quotes SET status='paid',updated_at=NOW() WHERE stripe_invoice_id=$1",[event.data.object.id]);
 if(event.type==='invoice.payment_failed')await c.query("UPDATE quotes SET status='invoiced',updated_at=NOW() WHERE stripe_invoice_id=$1 AND status<>'paid'",[event.data.object.id]);
 await c.query('COMMIT');res.json({received:true});
 }catch(e){if(c){try{await c.query('ROLLBACK');}catch{}}console.error('Webhook processing failed:',e.message);res.status(500).send('Webhook failed; Stripe may retry.');}
 finally{if(c)c.release();}
});
// Only the public site and the staging site may submit quote requests cross-origin.
const allowedQuoteOrigins=[process.env.PUBLIC_BASE_URL,process.env.PUBLIC_SITE_URL]
 .filter(Boolean)
 .map(value=>{try{return new URL(value).origin;}catch{return null;}})
 .filter(Boolean);
function quoteCors(req,res,next){
 const origin=req.get('origin');
 if(origin&&!allowedQuoteOrigins.includes(origin))return res.status(403).json({error:'This website is not allowed to submit quote requests.'});
 if(origin){
  res.setHeader('Access-Control-Allow-Origin',origin);
  res.setHeader('Vary','Origin');
  res.setHeader('Access-Control-Allow-Methods','POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers','Content-Type');
  res.setHeader('Access-Control-Max-Age','600');
 }
 if(req.method==='OPTIONS')return res.sendStatus(204);
 next();
}
app.use('/api/quotes',quoteCors);
app.use(express.json({limit:'200kb'}));
app.get('/api/health',async(_req,res)=>{try{await ensureDb();await pool.query('SELECT 1');res.json({ok:true,database:'connected',stripeTestModeConfigured:!!stripe});}catch(e){console.error('Health check:',e.message);res.status(503).json({ok:false,database:'not ready'});}});
app.post('/api/quotes',async(req,res)=>{
 if(limited('quote:'+req.ip,10,3600000))return res.status(429).json({error:'Too many requests. Please call 443-893-1777.'});
 try{await ensureDb();const b=req.body||{},v={name:String(b.name||'').trim(),phone:String(b.phone||'').trim(),email:String(b.email||'').trim().toLowerCase(),project:String(b.project||'').trim(),pieces:Number(b.pieces),location:String(b.location||'').trim(),details:String(b.details||'').trim(),date:b.date?String(b.date):null,window:String(b.window||'').slice(0,80),brand:String(b.brand||'').trim().slice(0,160),estimate:String(b.estimate||'').slice(0,80)};
 if(!v.name||v.name.length>120||!v.phone||v.phone.length>40||! /^\S+@\S+\.\S+$/.test(v.email)||v.email.length>254||!v.project||v.project.length>120||!v.location||v.location.length>120||!Number.isInteger(v.pieces)||v.pieces<1||v.pieces>500||!v.details||v.details.length>5000)return res.status(400).json({error:'Please complete all required fields with valid information.'});
 if(v.date){const d=new Date(v.date+'T00:00:00Z');if(!/^\d{4}-\d{2}-\d{2}$/.test(v.date)||Number.isNaN(d.getTime())||d.toISOString().slice(0,10)!==v.date||v.date<new Date().toISOString().slice(0,10))return res.status(400).json({error:'Please choose a valid date that is today or later.'});}
 const q=await pool.query('INSERT INTO quotes(name,phone,email,project,pieces,location,preferred_date,preferred_window,brand,details,estimate) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id',[v.name,v.phone,v.email,v.project,v.pieces,v.location,v.date,v.window,v.brand,v.details,v.estimate]);
 res.status(201).json({ok:true,quoteNumber:q.rows[0].id,message:'Your quote request has been received.'});
 }catch(e){console.error('Quote submission failed:',e.message);res.status(503).json({error:'We could not save your request. Call 443-893-1777 or email claytonpremiere@gmail.com.'});}
});
app.post('/api/admin/login',sameOrigin,(req,res)=>{
 if(limited('login:'+req.ip,8,900000))return res.status(429).json({error:'Too many sign-in attempts. Try again later.'});
 if(!process.env.ADMIN_PASSWORD||process.env.ADMIN_PASSWORD.length<14||!process.env.SESSION_SECRET||process.env.SESSION_SECRET.length<32)return res.status(503).json({error:'Set a strong ADMIN_PASSWORD in Render to activate the dashboard.'});
 if(!equal(String(req.body?.password||''),process.env.ADMIN_PASSWORD))return res.status(401).json({error:'Incorrect password.'});
 attempts.delete('login:'+req.ip);const exp=String(Date.now()+43200000);
 res.setHeader('Set-Cookie','cp_admin='+encodeURIComponent(exp+'.'+hmac(exp))+'; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200');res.json({ok:true});
});
app.post('/api/admin/logout',sameOrigin,owner,(_req,res)=>{res.setHeader('Set-Cookie','cp_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');res.json({ok:true});});
app.get('/api/admin/quotes',owner,async(_req,res)=>{try{await ensureDb();const q=await pool.query('SELECT id,name,phone,email,project,pieces,location,preferred_date,preferred_window,brand,details,estimate,status,final_amount_cents,stripe_invoice_id,invoice_url,created_at FROM quotes ORDER BY created_at DESC LIMIT 300');res.json(q.rows);}catch(e){console.error('Admin list failed:',e.message);res.status(503).json({error:'Could not load quote requests.'});}});
app.post('/api/admin/quotes/:id/decline',sameOrigin,owner,async(req,res)=>{try{await ensureDb();const q=await pool.query("UPDATE quotes SET status='declined',updated_at=NOW() WHERE id=$1 AND status='pending' RETURNING id",[Number(req.params.id)]);if(!q.rowCount)return res.status(409).json({error:'Only pending quote requests can be declined.'});res.json({ok:true});}catch(e){res.status(503).json({error:'Could not decline quote.'});}});
app.post('/api/admin/quotes/:id/approve',sameOrigin,owner,async(req,res)=>{
 const id=Number(req.params.id),dollars=Number(req.body?.amount);if(!Number.isSafeInteger(id)||id<1||!Number.isFinite(dollars)||dollars<=0||dollars>100000)return res.status(400).json({error:'Enter a valid final price.'});
 if(!stripe)return res.status(503).json({error:'Stripe test mode has not been connected yet.'});const cents=Math.round(dollars*100);let c,q;
 try{await ensureDb();c=await pool.connect();await c.query('BEGIN');const found=await c.query('SELECT * FROM quotes WHERE id=$1 FOR UPDATE',[id]);if(!found.rowCount){await c.query('ROLLBACK');return res.status(404).json({error:'Quote not found.'});}
 q=found.rows[0];if(q.status==='declined'){await c.query('ROLLBACK');return res.status(409).json({error:'This quote was declined.'});}
 if(q.status==='paid'||q.status==='invoiced'){await c.query('COMMIT');return res.json({ok:true,paid:q.status==='paid',invoiceUrl:q.invoice_url,message:'Invoice already exists for this quote.'});}
 if(q.status==='approved'&&Number(q.final_amount_cents)!==cents){await c.query('ROLLBACK');return res.status(409).json({error:'Retry using the amount already approved.'});}
 if(q.status==='pending'){await c.query("UPDATE quotes SET status='approved',final_amount_cents=$2,updated_at=NOW() WHERE id=$1",[id,cents]);q.status='approved';q.final_amount_cents=cents;}await c.query('COMMIT');
 }catch(e){if(c){try{await c.query('ROLLBACK');}catch{}}console.error('Approval reserve failed:',e.message);return res.status(503).json({error:'Could not prepare this quote. Refresh and retry.'});}finally{if(c)c.release();}
 try{
 const customer=q.stripe_customer_id?await stripe.customers.retrieve(q.stripe_customer_id):await stripe.customers.create({name:q.name,email:q.email,phone:q.phone,metadata:{quote_id:String(id)}},{idempotencyKey:'cp-customer-'+id});
 let invoice=q.stripe_invoice_id?await stripe.invoices.retrieve(q.stripe_invoice_id):await stripe.invoices.create({customer:customer.id,collection_method:'send_invoice',days_until_due:3,auto_advance:false,metadata:{quote_id:String(id)},description:'Clayton Premiere furniture assembly — quote #'+id},{idempotencyKey:'cp-invoice-'+id+'-'+cents});
 if(!q.stripe_invoice_id)await stripe.invoiceItems.create({customer:customer.id,invoice:invoice.id,amount:cents,currency:'usd',description:q.project+' ('+q.pieces+' items) — quote #'+id},{idempotencyKey:'cp-item-'+id+'-'+cents});
 if(invoice.status==='draft')invoice=await stripe.invoices.finalizeInvoice(invoice.id);if(!invoice.hosted_invoice_url)invoice=await stripe.invoices.retrieve(invoice.id);if(!invoice.hosted_invoice_url)throw new Error('Hosted invoice URL unavailable.');
 await pool.query("UPDATE quotes SET stripe_customer_id=$2,stripe_invoice_id=$3,invoice_url=$4,updated_at=NOW() WHERE id=$1 AND status='approved'",[id,customer.id,invoice.id,invoice.hosted_invoice_url]);
 const sent=await stripe.invoices.sendInvoice(invoice.id,{}, {idempotencyKey:'cp-send-'+id+'-'+cents});const url=sent.hosted_invoice_url||invoice.hosted_invoice_url;
 await pool.query("UPDATE quotes SET status=CASE WHEN status='paid' THEN 'paid' ELSE 'invoiced' END,invoice_url=$2,updated_at=NOW() WHERE id=$1 AND status IN('approved','invoiced','paid')",[id,url]);res.json({ok:true,invoiceUrl:url,message:'Stripe test invoice sent.'});
 }catch(e){console.error('Stripe invoice failed:',e.message);res.status(502).json({error:'Invoice could not be completed. The approved request is saved so you can retry the same amount.'});}
});
app.get('/admin',(_req,res)=>res.sendFile(path.join(__dirname,'admin.html')));
app.get('/',(_req,res)=>res.sendFile(path.join(__dirname,'index.html')));
app.get('*',(_req,res)=>res.status(404).send('Page not found.'));
app.listen(port,()=>console.log('Clayton Premiere staging server listening on '+port));
