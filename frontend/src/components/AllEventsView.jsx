import React from "react";

export default function AllEventsView({ events }) {
  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">All Events (Raw)</h1>
      <pre className="bg-black text-green-400 p-4 rounded overflow-auto">
        {JSON.stringify(events, null, 2)}
      </pre>
    </div>
  );
}
