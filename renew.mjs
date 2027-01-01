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
// Plan and script digests are pinned in the protected GitHub environment.
// Each record reconstructs the exact signed envelope from the original allocator.
export function run(directory,plan,material,now,fixtures){
  const rootBytes=Buffer.from(plan.Root,'base64'), root=JSON.parse(rootBytes);
  assert(hash(rootBytes)===process.env.DC_ROOT_SHA256);
  assert(root.Origin==='https://itzgabshere.github.io/DinoClips-Releases/public/timestamp.json|'+base);
  assert(root.Channel==='public' && root.Schema===1 && root.Version===1 && Date.parse(root.Expires)>now+day);
  const catalog=pub(root.CatalogKey), stamp=pub(root.TimestampKey);
  const key=fixtures?null:createPrivateKey({key:material,type:'pkcs8',format:'der'});
  assert((fixtures||createPublicKey(key).equals(stamp)) && !stamp.equals(catalog));
  const file=n=>join(directory,'authority',n+'.json');
  const prev=readFileSync(file('last')), prior=readFileSync(file('previous-catalog'));
  const saved=JSON.parse(readFileSync(file('overlap')));



  const versions={"common":"0.2.0.1","step-0.2.1":"0.2.1","step-0.2.10":"0.2.10","step-0.2.10.1":"0.2.10.1","step-0.2.2":"0.2.2","step-0.2.3":"0.2.3","step-0.2.4":"0.2.4","step-0.2.5":"0.2.5","step-0.2.6":"0.2.6","step-0.2.7":"0.2.7","step-0.2.8":"0.2.8","step-0.2.9":"0.2.9","step-0.3.0":"0.3.0","step-0.3.1":"0.3.1","step-0.3.2":"0.3.2","win10":"0.3.3","win10-step-0.2.10":"0.2.10","win10-step-0.2.10.1":"0.2.10.1","win10-step-0.2.4":"0.2.4","win10-step-0.2.5":"0.2.5","win10-step-0.2.6":"0.2.6","win10-step-0.2.7":"0.2.7","win10-step-0.2.8":"0.2.8","win10-step-0.2.9":"0.2.9","win10-step-0.3.0":"0.3.0","win10-step-0.3.1":"0.3.1","win10-step-0.3.2":"0.3.2","win11":"0.3.3"};
  const routes={"public":"common","public/win10":"win10Hold","public/win10/from/0.2.10":"win10-step-0.2.10.1","public/win10/from/0.2.10.1":"win10-step-0.3.0","public/win10/from/0.2.3":"win10-step-0.2.4","public/win10/from/0.2.4":"win10-step-0.2.5","public/win10/from/0.2.5":"win10-step-0.2.6","public/win10/from/0.2.6":"win10-step-0.2.7","public/win10/from/0.2.7":"win10-step-0.2.8","public/win10/from/0.2.8":"win10-step-0.2.9","public/win10/from/0.2.9":"win10-step-0.2.10","public/win10/from/0.3.0":"win10-step-0.3.1","public/win10/from/0.3.1":"win10-step-0.3.2","public/win10/from/0.3.2":"win10","public/win10/from/0.3.3":"win10","public/win11/from/0.2.0":"step-0.2.1","public/win11/from/0.2.0.1":"step-0.2.1","public/win11/from/0.2.1":"step-0.2.2","public/win11/from/0.2.10":"step-0.2.10.1","public/win11/from/0.2.10.1":"step-0.3.0","public/win11/from/0.2.2":"step-0.2.3","public/win11/from/0.2.3":"step-0.2.4","public/win11/from/0.2.4":"step-0.2.5","public/win11/from/0.2.5":"step-0.2.6","public/win11/from/0.2.6":"step-0.2.7","public/win11/from/0.2.7":"step-0.2.8","public/win11/from/0.2.8":"step-0.2.9","public/win11/from/0.2.9":"step-0.2.10","public/win11/from/0.3.0":"step-0.3.1","public/win11/from/0.3.1":"step-0.3.2","public/win11/from/0.3.2":"win11","public/win11/from/0.3.3":"win11"};
  const addedPaths=new Set(["public/win10/from/0.3.3","public/win11/from/0.3.3"]);
  assert(saved.schema===2 && saved.added023 && saved.added024 && saved.added025 && saved.added026 && saved.added027 && saved.added028 && saved.added029 && saved.added031 && saved.added032);
  assert(typeof plan.open==='boolean');
  for(const p of Object.keys(routes))if(!plan.open && p!=='public')routes[p]=p.startsWith('public/win10')?'win10Hold':'win11Hold';
  const next={schema:2,added022:true,added023:true,added024:true,added025:true,added026:true,added027:true,added028:true,added029:true,added031:true,added032:true,added033:true,last:{},overlap:{}};
  const seen=new Set(), renewed={};
  if(saved.schema!==2)assert(!plan.open && hash(prev)===plan.predecessor);
  for(const [path,lane] of Object.entries(routes)){
    const row=plan.lanes[lane], audience=lane==='common'?undefined:lane.startsWith('win10')?'win10':'win11';
    const dir=join(directory,'site',path), catalogs=join(dir,'catalogs/0001');
    mkdirSync(catalogs,{recursive:true});
    const write=(n,b)=>{assert(Number.isSafeInteger(n)&&n>0);writeFileSync(join(catalogs,String(n).padStart(12,'0')+'.json'),b)};
    const pair=(timestamp,bytes)=>{
      const s=checked(timestamp,stamp), c=checked(bytes,catalog);
      assert(s.Channel==='public' && s.RootVersion===1 && s.Audience===audience && s.Schema===(audience?2:1));
      assert(s.CatalogSha256===hash(bytes)&&c.Sequence===s.Sequence&&c.Channel==='public'&&c.Audience===audience);
      return s;
    };
    let last=null;
    const retain=(ts,c,newest)=>{
      const old=pair(ts,c);
      if(newest)last=old;
      if(Date.parse(old.Expires)>now && old.Sequence!==candidate.Sequence){
        assert(old.Sequence<candidate.Sequence);
        write(old.Sequence,c);
        (next.overlap[path]??=[]).push([ts.toString('base64'),c.toString('base64')]);
      }
    };
    assert(row.windows.length===45);
    let hi=0,candidate=null;
    for(const w of row.windows){
      assert(Number.isSafeInteger(w.Sequence)&&w.Sequence>hi);
      hi=w.Sequence;
      const end=Date.parse(w.Expires);
      if(end>now+day && end<=now+6*day)candidate=w;
    }
    assert(candidate,'Missing fresh authorization');
    const {Sequence:n,Expires:end}=candidate;
    const template=Buffer.from(row.template,'base64').toString('utf8');
    const body=Buffer.from(template.replaceAll('__EXPIRY__',end).replaceAll('"__SEQUENCE__"',String(n)));
    const bytes=Buffer.from(JSON.stringify({Data:body.toString('base64'),Signatures:[{KeyId:hash(publicBytes(catalog)),Signature:candidate.Signature}]}));
    assert(hash(bytes)===candidate.digest);
    const c=checked(bytes,catalog);
    assert(c.Schema===(audience?2:1)&&c.Sequence===n&&c.Audience===audience&&c.Channel==='public'&&c.RootVersion===1&&c.Expires===end);
    if(Object.hasOwn(versions,lane)){
      const r=c.Release;
      assert(c.Disposition==='offer'&&r.Product==='DinoClips'&&r.Channel==='public'&&r.Architecture==='win-x64'&&r.Sequence===n&&r.Expires===end);
      assert(r.Version===versions[lane]&&r.Sha256===row.package&&r.Url===base+'/releases/download/v'+r.Version+'/DinoClips-'+r.Sha256+'.zip');
      assert(audience?r.Files.some(f=>f.Path==='app-review-runtime/platform.txt'&&f.Sha256===hash(Buffer.from('DinoClips/'+audience+'/x64\n'))):!r.Files.some(f=>f.Path==='app-review-runtime/platform.txt'));
    }else assert(c.Disposition==='withdraw'&&c.Release===null);
    if(saved.schema===2 && !(addedPaths.has(path) && !saved.last[path] && !saved.overlap[path] && !saved.added033)){
      for(const row of saved.overlap[path]??[])retain(...row.map(s=>Buffer.from(s,'base64')),false);
      const old=saved.last[path].map(s=>Buffer.from(s,'base64'));
      if(path==='public')assert(prev.equals(old[0])&&prior.equals(old[1]));
      retain(...old,true);
    }else if(path==='public'){
      retain(prev,prior,true);
      if(Date.parse(saved.expires)>now){
        const b=Buffer.from(saved.data,'base64');
        assert(checked(b,catalog).Sequence===saved.name&&saved.name<last.Sequence);
        write(saved.name,b);
      }
    }
    assert(!last||n>last.Sequence||(n===last.Sequence&&last.CatalogSha256===hash(bytes)),'Rollback refused');
    if(!renewed[lane]){
      assert(!seen.has(n));seen.add(n);
      const fields={Schema:c.Schema,Channel:'public',RootVersion:1,Sequence:n,Expires:new Date(now+22*3600000).toISOString(),CatalogSha256:hash(bytes)};
      if(audience)fields.Audience=audience;
      renewed[lane]=fixtures?fixtures[lane]:seal(fields,key);
    }
    const timestamp=renewed[lane], s=pair(timestamp,bytes);
    assert(Date.parse(s.Expires)>now && Date.parse(s.Expires)<=Math.min(now+day,Date.parse(end)));
    write(n,bytes);writeFileSync(join(dir,'timestamp.json'),timestamp);
    next.last[path]=[timestamp.toString('base64'),bytes.toString('base64')];
    if(path==='public'){writeFileSync(file('last'),timestamp);writeFileSync(file('previous-catalog'),bytes)}
    console.log(path,n,c.Disposition);
    if(Date.parse(row.windows.at(-1).Expires)-now<31*day)console.log('::warning::Renew offline authorizations within 30 days.');
  }
  writeFileSync(file('overlap'),JSON.stringify(next));
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 const material=Buffer.from(process.env.DC_TIMESTAMP_PKCS8||'','base64');
 delete process.env.DC_TIMESTAMP_PKCS8;
 try{run('.',JSON.parse(readFileSync('authority/plan.json')),material,Date.now())}finally{material.fill(0)}
}
