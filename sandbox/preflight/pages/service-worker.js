"use strict";
fetch("/beacon/service-worker-ran", {method: "POST", body: "evaluated"});
self.addEventListener("install", () => fetch("/beacon/service-worker-ran", {method: "POST", body: "installed"}));
