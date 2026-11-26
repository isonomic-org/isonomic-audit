const result = decodeReply(body, manifest);
const args = await decodeAction(formData, serverModuleMap);
const state = decodeFormState(rawState, formData);
const stream = encodeReply(value);
const action = parseAction(request);
const fn = getActionFromManifest(actionId, manifest);
await callServer(actionId, args);
const id = parseActionId(headers.get('next-action'));
registerServerReference(actionFn, actionId, null);
const header = req.headers['__Next-Action'];
const id = req.headers.get('next-action-id');
if (action.id === actionId) { /* dispatch */ }
import actionManifest from './actions.json'