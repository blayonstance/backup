// eventsCache.js - Single shared in-memory cache of eve.json, read once and
// reused by server.js's HTTP routes AND alertMonitor.js's scan loop. Both
// used to independently fs.readFileSync + JSON.parse the whole file (server.js
// on a 5-min cache, alertMonitor.js on every 60s scan tick, uncached) --
// two full-file parses running on overlapping schedules on a box tight on
// RAM. Sharing one cache means at most one read pipeline instead of two.

import fs from "fs";

const EVE_PATH = "/home/meeyyabello/logs/eve.json";
const CACHE_DURATION = 5 * 60 * 1000;

let eventsCache = null;
let cacheTimestamp = null;
let fileWatcher = null;

function loadEventsFromFile() {
  try {
    const data = fs.readFileSync(EVE_PATH, "utf8");
    return data
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  } catch (err) {
    console.error("❌ Error reading eve.json:", err);
    return [];
  }
}

export function getCachedEvents() {
  const now = Date.now();
  if (eventsCache && now - cacheTimestamp < CACHE_DURATION) {
    return eventsCache;
  }
  eventsCache = loadEventsFromFile();
  cacheTimestamp = now;
  return eventsCache;
}

export function watchEveFile() {
  try {
    if (fileWatcher) fileWatcher.close();
    fileWatcher = fs.watch(EVE_PATH, () => {
      eventsCache = null;
      cacheTimestamp = null;
      console.log("📝 eve.json updated → cache invalidated");
    });
  } catch (err) {
    console.log("Couldn't watch eve.json:", err);
  }
}
