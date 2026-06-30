import React from "react";

export default function QuicView({ events }) {
  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">QUIC Events</h1>
      <pre>{JSON.stringify(events, null, 2)}</pre>
    </div>
  );
}
