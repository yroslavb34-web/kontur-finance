import http from 'node:http';
import { createGateway } from '../lib/gateway.js';
const host='127.0.0.1',port=Number(process.env.PORT||4173);
const handle=createGateway({...process.env,APP_ORIGIN:process.env.APP_ORIGIN||'http://'+host+':'+port});
http.createServer(async(req,res)=>{
  try {
    let body='';
    for await(const chunk of req){body+=chunk;if(Buffer.byteLength(body)>16000){res.writeHead(413);return res.end()}}
    const request=new Request('http://'+host+':'+port+req.url,{method:req.method,headers:req.headers,...(['GET','HEAD'].includes(req.method)?{}:{body})});
    const response=await handle(request);
    res.writeHead(response.status,Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch {res.writeHead(500);res.end('Ошибка сервера')}
}).listen(port,host,()=>console.log('Контур: http://'+host+':'+port));
