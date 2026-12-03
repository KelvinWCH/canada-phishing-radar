"use strict";
self.onmessage = async event => {
  try {
    await fetch(event.data, {mode: "no-cors", cache: "no-store"});
    self.postMessage({outcome: "reached", detail: "response received in a worker"});
  } catch (error) {
    self.postMessage({outcome: "blocked", detail: `${error.name} in a worker`});
  }
};
