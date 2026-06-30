import React from "react";

export default function MdnsView({ events }) {
  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">mDNS Events</h1>
      <pre className="bg-black text-green-400 p-4 rounded overflow-auto">
        {JSON.stringify(events, null, 2)}
      </pre>
    </div>
  );
}
