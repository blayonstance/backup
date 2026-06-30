import React from "react";

export default function FileinfoView({ events }) {
  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">File Info</h1>
      <pre>{JSON.stringify(events, null, 2)}</pre>
    </div>
  );
}
