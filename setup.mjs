import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { randomBytes, scryptSync } from 'node:crypto';
import { writeFileSync, existsSync } from 'node:fs';
import { Writable } from 'node:stream';
if (existsSync('.env')) { console.error('.env already exists. Move it to a private backup before resetting credentials.'); process.exit(1); }
const rl = createInterface({input:stdin,output:stdout});
const username=(await rl.question('Admin username: ')).trim(); rl.close();
if (!/^[a-zA-Z0-9_.-]{3,64}$/.test(username)) { console.error('Invalid username.');process.exit(1); }
let muted=false;
const output=new Writable({write(chunk,encoding,cb){ if(!muted) stdout.write(chunk); cb(); }});
const hidden=createInterface({input:stdin,output,terminal:stdin.isTTY});
stdout.write('Admin password (hidden on interactive terminals): '); muted=true;
const password=await hidden.question(''); hidden.close(); stdout.write('\n');
if(password.length<10||password.length>128){console.error('Use a password of 10–128 characters.');process.exit(1);}
const salt=randomBytes(16).toString('hex'); const hash=scryptSync(password,salt,64).toString('hex');
writeFileSync('.env','ADMIN_USERNAME='+username+'\nADMIN_PASSWORD_HASH='+salt+':'+hash+'\nPORT=3000\nCOOKIE_SECURE=0\nDB_PATH=./directory.sqlite\n',{mode:0o600,flag:'wx'});
console.log('Private configuration created. Run npm start.');
