export function memoryRedis() {
  const data = new Map();
  return { data, key:name=>'test:'+name, async command(args) {
    const [command,...rest] = args;
    if(command==='GET') return data.get(rest[0]) ?? null;
    if(command==='SET') { if(rest.includes('NX') && data.has(rest[0])) return null; data.set(rest[0],rest[1]); return 'OK'; }
    if(command==='DEL') return data.delete(rest[0])?1:0;
    if(command==='EVAL') {
      const [script,,key,...values] = rest;
      if(script.includes('kontur:cas')) {
        const old = data.get(key);
        if((values[0]==='0'&&!data.has(key)) || (values[0]==='1'&&old===values[1])){data.set(key,values[2]);return 1}return 0;
      }
      if(script.includes('kontur:release')){if(data.get(key)===values[0])return data.delete(key)?1:0;return 0}
      if(script.includes('kontur:rate')){const count=Number(data.get(key)||0)+1;data.set(key,count);return count}
    }
    throw Error('Unsupported test command: '+command);
  }};
}
