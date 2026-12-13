import {createPublicKey,createPrivateKey,createHash,sign,verify,constants} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,existsSync,copyFileSync,readdirSync,lstatSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';

const day=86400000, base='https://github.com/ItzGabshere/DinoClips-Releases';
const hash=b=>createHash('sha256').update(b).digest('hex').toUpperCase();
const publicBytes=key=>key.export({type:'spki',format:'der'});
const pss=key=>({key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32});
function pub(b64){
  const k=createPublicKey({type:'spki',format:'der',key:Buffer.from(b64,'base64')});
  assert.equal(k.asymmetricKeyType,'rsa');
  assert(k.asymmetricKeyDetails.modulusLength>=3072);
  return k;
}
function checked(bytes,key){
  const {Data,Signatures}=JSON.parse(bytes);
  const buffer=Buffer.from(Data,'base64');
  assert.equal(Signatures.length,1);
  assert.equal(Signatures[0].KeyId,hash(publicBytes(key)));
  assert(verify('sha256',buffer,pss(key),Buffer.from(Signatures[0].Signature,'base64')),'Invalid signature');
  return JSON.parse(buffer);
}
function seal(body,key){
  const b=Buffer.from(JSON.stringify(body));
  return Buffer.from(JSON.stringify({Data:b.toString('base64'),Signatures:[{KeyId:hash(publicBytes(createPublicKey(key))),Signature:sign('sha256',b,pss(key)).toString('base64')}]}));
}
// This role only attests freshness. Without the release key it cannot sign any offer.
export function refresh(plan,material,now,last){
  const {Root:root,Template,Windows}=plan;
  assert.equal(root.Origin,'https://itzgabshere.github.io/DinoClips-Releases/public/timestamp.json|'+base);
  assert(root.Channel==='public' && root.Schema===1 && root.Version===1 && Date.parse(root.Expires)>now+day);
  const catalog=pub(root.CatalogKey), stamp=pub(root.TimestampKey);
  const key=createPrivateKey({key:material,type:'pkcs8',format:'der'});
  assert(createPublicKey(key).equals(stamp) && !stamp.equals(catalog),'Mismatched timestamp signer');
  const template=Buffer.from(Template,'base64').toString('utf8');
  assert(Windows.length>0 && Windows.length<=90);
  let selected,previous=0;
  for (const w of Windows){
    assert(Number.isSafeInteger(w.Sequence) && w.Sequence>previous);
    previous=w.Sequence;
    const end=Date.parse(w.Expires);
    if(!(end>now+day && end<=now+6*day))continue;
    const body=Buffer.from(template.replaceAll('__EXPIRY__',w.Expires).replaceAll('"__SEQUENCE__"',String(w.Sequence)));
    const bytes=Buffer.from(JSON.stringify({Data:body.toString('base64'),Signatures:[{KeyId:hash(publicBytes(catalog)),Signature:w.Signature}]}));
    const c=checked(bytes,catalog);
    assert(c.Schema===1 && c.Channel==='public' && c.RootVersion===1 && c.Sequence===w.Sequence && c.Expires===w.Expires);
    if(c.Disposition==='offer'){
      const r=c.Release;
      assert(r.Product==='DinoClips' && r.Channel==='public' && r.Architecture==='win-x64' && r.Sequence===c.Sequence && r.Expires===c.Expires);
      assert(/^[A-F0-9]{64}$/.test(r.Sha256) && /^\d+\.\d+\.\d+$/.test(r.Version));
      assert.equal(r.Url,base+'/releases/download/v'+r.Version+'/DinoClips-'+r.Sha256+'.zip');
    }else assert(c.Disposition==='withdraw' && c.Release===null);
    selected={seq:w.Sequence,bytes};
  }
  assert(selected,'No signed authorization covers the current UTC window');
  const {seq,bytes}=selected;
  if(last){
    const old=checked(last,stamp);
    assert(old.RootVersion===1 && old.Channel==='public' && (seq>old.Sequence || (seq===old.Sequence && old.CatalogSha256===hash(bytes))),'Renewal rollback');
  }
  const timestamp=seal({Schema:1,Channel:'public',RootVersion:1,Sequence:seq,Expires:new Date(now+23*3600000).toISOString(),CatalogSha256:hash(bytes)},key);
  assert.equal(checked(timestamp,stamp).CatalogSha256,hash(bytes));
  return {seq,bytes,timestamp};
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  const plan=JSON.parse(readFileSync('authority/plan.json'));
  assert.equal(hash(Buffer.from(JSON.stringify(plan.Root))),process.env.DC_ROOT_SHA256);
  const material=Buffer.from(process.env.DC_TIMESTAMP_PKCS8||'','base64');
  delete process.env.DC_TIMESTAMP_PKCS8;
  const prev='authority/last.json';
  const now=Date.now();
  const result=refresh(plan,material,now,existsSync(prev)?readFileSync(prev):null);
  material.fill(0);
  const out='site/public', folder=join(out,'catalogs','0001');
  mkdirSync(folder,{recursive:true});
  // Retain the previous on-site catalog for the cache overlap at a cutover.
  const prior='authority/previous-catalog.json';
  if(existsSync(prior)){
    const old=readFileSync(prior);
    const last=checked(readFileSync(prev),pub(plan.Root.TimestampKey));
    assert.equal(hash(old),last.CatalogSha256);
    if(Date.parse(last.Expires)>now && last.Sequence!==result.seq){
      writeFileSync(join(folder,String(last.Sequence).padStart(12,'0')+'.json'),old);
      writeFileSync('authority/overlap.json',JSON.stringify({name:last.Sequence,expires:last.Expires,data:old.toString('base64')}));
    }
  }
  if(existsSync('authority/overlap.json')){
    const overlap=JSON.parse(readFileSync('authority/overlap.json'));
    if(Date.parse(overlap.expires)>now && Number.isSafeInteger(overlap.name) && overlap.name<result.seq){
      const b=Buffer.from(overlap.data,'base64');
      assert.equal(checked(b,pub(plan.Root.CatalogKey)).Sequence,overlap.name);
      writeFileSync(join(folder,String(overlap.name).padStart(12,'0')+'.json'),b);
    }
  }
  writeFileSync(join(folder,String(result.seq).padStart(12,'0')+'.json'),result.bytes);
  writeFileSync(join(out,'timestamp.json'),result.timestamp);
  writeFileSync(prev,result.timestamp);
  writeFileSync(prior,result.bytes);
  if(Date.parse(plan.Windows.at(-1).Expires)-now<31*day) console.log('::warning::Renew the offline release authorization within 30 days.');
  console.log('Signed freshness for sequence '+result.seq);
}
