import { arrange } from "./layout.mjs";
self.onmessage = (e) => {
  self.postMessage(arrange(e.data));
};
