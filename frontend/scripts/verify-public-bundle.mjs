// Release allowlist: review public assets explicitly.
import { readdir, readFile, lstat } from 'node:fs/promises';
import { resolve, relative, sep } from 'node:path';
import { gzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';

const root = resolve('dist-public');
const approved = new Set(['index.html','favicon.svg','icons.svg','images/honeynet-hero.svg','images/blackgrid.webp','images/blackgrid.png','images/blackgrid.jpg','images/blackgrid.jpeg','videos/honeynet-hero.mp4']);
for(const view of ['monitoring','investigations','classifier'])for(const ext of ['webp','png','jpg','jpeg'])approved.add('images/blackgrid-'+view+'.'+ext);
let staticBytes=0, jsGzip=0;
const inventory=[];
async function inspect(dir){
  for(const name of (await readdir(dir)).sort()){
    const full=resolve(dir,name), info=await lstat(full), path=relative(root,full).split(sep).join('/');
    if(info.isSymbolicLink())throw Error('Symlink in public output: '+path);
    if(info.isDirectory()){await inspect(full);continue;}
    if(!info.isFile() || (!approved.has(path) && !/^assets\/[A-Za-z0-9_-]+-[A-Za-z0-9_-]+\.(js|css)$/.test(path))) throw Error('Unapproved public output: '+path);
    if(path.endsWith('.mp4')){if(info.size>12*1024*1024)throw Error('Optional hero video exceeds 12 MiB.');}
    else {staticBytes+=info.size;if(path.startsWith('images/') && info.size>2*1024*1024)throw Error('Image exceeds 2 MiB: '+path);}
    const bytes=await readFile(full);
    if(path.endsWith('.js'))jsGzip+=gzipSync(bytes).length;
    inventory.push({path,bytes:info.size,sha256:createHash('sha256').update(bytes).digest('hex')});
  }
}
await inspect(root);
const html=await readFile(resolve(root,'index.html'),'utf8');
if(!html.includes('HONEYNET') || !/<script[^>]+src="[^"]+\.js"/.test(html))throw Error('Missing public HTML or JS entry.');
if(!inventory.some(x=>x.path==='images/honeynet-hero.svg'))throw Error('Missing fallback poster.');
if(staticBytes>3*1024*1024 || jsGzip>500*1024 || jsGzip===0)throw Error('Public asset budget exceeded or missing JavaScript.');
console.log(JSON.stringify({files:inventory.length,staticBytes,jsGzip,inventory},null,2));
