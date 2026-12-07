const enc=new TextEncoder(), dec=new TextDecoder();
const b64=a=>btoa(String.fromCharCode(...new Uint8Array(a)));
const un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
export async function derive(password,salt){const base=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
export const newSalt=()=>crypto.getRandomValues(new Uint8Array(16));
export async function seal(data,key,salt){const iv=crypto.getRandomValues(new Uint8Array(12));const bytes=enc.encode(JSON.stringify(data));if(bytes.length>30000)throw Error('Limit danych');return {version:2,salt:b64(salt),iv:b64(iv),cipher:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode('FR-v2')},key,bytes))};}
export async function open(box,password){if(box.version!==2||typeof box.cipher!=='string'||box.cipher.length>50000)throw Error('Format');const salt=un64(box.salt),iv=un64(box.iv);if(salt.length!==16||iv.length!==12)throw Error('Format');const key=await derive(password,salt);const data=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode('FR-v2')},key,un64(box.cipher))));return {data,key,salt};}
