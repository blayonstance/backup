import React from "react";

export default function DhcpView({ events }) {
  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">DHCP Events</h1>
      <pre>{JSON.stringify(events, null, 2)}</pre>
    </div>
  );
}
