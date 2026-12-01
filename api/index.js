import { createGateway } from '../lib/gateway.js';
const handle = createGateway(process.env);
export default { fetch: handle };
