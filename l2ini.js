// Puts the address of our server into the player's own l2.ini. Everything happens in the browser, the file is sent nowhere.
(function(){
const ADDR='70.34.244.113';
const N=0x75b4d6de5c016544068a1acf125869f43d2e09fc55b8b1e289556daf9b8757635593446288b3653da1ce91c87bb1a5c18f16323495c55d7d72c0890a83f69bfd1fd9434eb1c02f3e4679edfa43309319070129c267c85604d87bb65bae205de3707af1d2108881abb567c3b3d069ae67c3a4c6a3aa93d26413d4c66094ae2039n;
const D=0x30b4c2d798d47086145c75063c8e841e719776e400291d7838d3e6c4405b504c6a07f8fca27f32b86643d2649d1d5f124cdd0bf272f0909dd7352fe10a77b34d831043d9ae541f8263c6fe3d1c14c2f04e43a7253a6dda9a8c1562cbd493c1b631a1957618ad5dfe5ca28553f746e2fc6f2db816c7db223ec91e955081c1de65n;
const M=0x97df398472ddf737ef0a0cd17e8d172f0fef1661a38a8ae1d6e829bc1c6e4c3cfc19292dda9ef90175e46e7394a18850b6417d03be6eea274d3ed1dde5b5d7bde72cc0a0b71d03608655633881793a02c9a67d9ef2b45eb7c08d4be329083ce450e68f7867b6749314d40511d09bc5744551baa86a89dc38123dc1668fd72d83n;
const KEYS=[[N,0x1dn,false],[M,0x35n,true]];
const pow=(b,e,n)=>{let r=1n;b%=n;while(e){if(e&1n)r=r*b%n;b=b*b%n;e>>=1n}return r};
const big=u=>BigInt('0x'+Array.from(u,x=>x.toString(16).padStart(2,'0')).join(''));
const bytes=v=>Uint8Array.from(v.toString(16).padStart(256,'0').slice(-256).match(/../g),x=>parseInt(x,16));
const join=a=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){o.set(x,i);i+=x.length}return o};
const text=u=>{let s='';for(const x of u)s+=String.fromCharCode(x);return s};
const raw=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
const le=n=>Uint8Array.of(n&255,n>>>8&255,n>>>16&255,n>>>24&255);
const crc=u=>{let c=-1;for(const x of u){c^=x;for(let k=0;k<8;k++)c=c>>>1^(c&1?0xedb88320:0)}return~c>>>0};
const through=async(u,t)=>{const r=new Blob([u]).stream().pipeThrough(t).getReader(),a=[];for(;;){const{done,value}=await r.read();if(done)return join(a);a.push(value);if(a.reduce((n,x)=>n+x.length,0)>2e6)throw Error('size')}};
async function open(u){
  const head=text(u.slice(0,28).filter((x,i)=>i%2===0));
  if(!head.startsWith('Lineage2Ver')){const t=text(u);if(/^\s*\[URL\]/im.test(t)&&!t.includes('\0'))return{t,kind:'plain'};throw Error('other')}
  const v=head.slice(11,14);
  if(v==='111')return{t:text(u.slice(28).map(x=>x^0xac)),kind:'111'};
  if(v!=='413')throw Error('version');
  const d=u.slice(28),n=Math.floor(d.length/128)*128;
  for(const[mod,e,orig]of KEYS){
    const a=[];let ok=n>0;
    for(let i=0;i<n&&ok;i+=128){const x=bytes(pow(big(d.slice(i,i+128)),e,mod)),z=x[3];if(z>124){ok=false;break}const p=128-z-((124-z)%4);a.push(x.slice(p,p+z))}
    if(!ok)continue;
    const o=join(a),size=o[0]|o[1]<<8|o[2]<<16|o[3]<<24;
    try{const t=await through(o.slice(4),new DecompressionStream('deflate'));if(t.length===size)return{t:text(t),kind:'413',orig}}catch(_){}
  }
  throw Error('key');
}
async function close(t,kind){
  if(kind==='plain')return raw(t);
  const head=s=>{const o=new Uint8Array(28);for(let i=0;i<14;i++)o[i*2]=s.charCodeAt(i);return o};
  if(kind==='111')return join([head('Lineage2Ver111'),raw(t).map(x=>x^0xac)]);
  const r=raw(t),z=join([le(r.length),await through(r,new CompressionStream('deflate'))]),a=[head('Lineage2Ver413')];
  for(let i=0;i<z.length;i+=124){const c=z.slice(i,i+124),b=new Uint8Array(128);b[3]=c.length;b.set(c,128-c.length-((124-c.length)%4));a.push(bytes(pow(big(b),D,N)))}
  const o=join(a);return join([o,new Uint8Array(12),le(crc(o)).reverse(),new Uint8Array(4)]);
}
async function change(u){
  const f=await open(u),re=/^([ \t]*ServerAddr[ \t]*=)[^\r\n]*/gim;
  if(!re.test(f.t))throw Error('address');
  const t=f.t.replace(re,'$1'+ADDR),out=await close(t,f.orig?'111':f.kind),back=await open(out);
  if(back.t!==t)throw Error('check');
  return{out,orig:!!f.orig,same:t===f.t};
}
// What the chosen system folder is. Sizes come from real clients: High Five has Interface.u of about 4.7 MB and item names of 480-700 KB.
function kind(files){
  const top=new Map(),all=[];
  for(const f of files){const p=(f.webkitRelativePath||f.name).toLowerCase().split('/');all.push(...p.slice(1));if(p.length<3)top.set(p[p.length-1],f)}
  const size=n=>top.has(n)?top.get(n).size:0,mid=(n,a,b)=>size(n)>a&&size(n)<b;
  if(!top.has('core.dll')&&!top.has('engine.dll')&&!top.has('interface.u'))return{k:'folder'};
  if(!mid('interface.u',42e5,53e5)||!(mid('itemname-e.dat',48e4,7e5)||mid('itemname-ru.dat',48e4,9e5)))return{k:'other'};
  if(all.some(n=>/^(iguard|frost|strix|smartguard|lameguard)/.test(n))||!mid('core.dll',85e4,11e5)||!mid('engine.dll',26e6,272e5)||size('l2.exe')>2e6)return{k:'guard'};
  if(!top.has('l2.exe')||!top.has('l2.ini'))return{k:'part',no:['l2.exe','l2.ini'].filter(n=>!top.has(n))};
  return{k:'good',ini:top.get('l2.ini')};
}
if(typeof module!=='undefined'){module.exports={change,open,kind};return}
const pick=document.getElementById('ownini'),say=document.getElementById('ownsay');
if(!pick)return;
const dir=document.getElementById('owndir');
if(dir)dir.addEventListener('change',async()=>{
  if(!dir.files.length)return;const r=kind(dir.files);dir.value='';
  if(r.k==='good'){await give(r.ini,'Клиент подходит: это High Five. ');return}
  say.className='bad';
  say.textContent=r.k==='folder'?'Это не папка system. Выберите папку system внутри папки игры.':
    r.k==='other'?'Этот клиент не подойдёт: это не High Five.':
    r.k==='guard'?'Похоже на High Five, но клиент изменён другим сервером: там своя защита или свои файлы. Наш файл в нём, скорее всего, не сработает. Нужен обычный клиент High Five.':
    'Клиент неполный: в папке system нет '+r.no.join(' и ')+'.';
});
pick.addEventListener('change',()=>{const f=pick.files[0];pick.value='';if(f)give(f,'')});
async function give(f,intro){
  say.className='';
  try{
    if(f.name.toLowerCase().replace(/ ?\(\d+\)/,'')!=='l2.ini'||f.size>200000)throw Error('name');
    say.textContent='Готовим файл...';
    const r=await change(new Uint8Array(await f.arrayBuffer())),a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([r.out],{type:'application/octet-stream'}));a.download='l2.ini';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),60000);
    say.textContent=intro+(r.same?'В этом файле уже стоит адрес нашего сервера.':'Готово: новый l2.ini скачан. Положите его в папку system с заменой.'+(r.orig?' Ваш файл от официальной версии игры: если она не запустится, верните старый l2.ini и напишите нам.':''));
  }catch(e){
    say.className='bad';
    say.textContent=e.message==='name'?'Нужен файл l2.ini из папки system вашей игры.':'Этот файл изменить не получилось. Возьмите готовый архив ниже или пришлите нам свой l2.ini.';
  }
}
})();
