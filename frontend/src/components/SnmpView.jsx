import React from "react";

export default function SnmpView({ events }) {
  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">SNMP Events</h1>
      <pre>{JSON.stringify(events, null, 2)}</pre>
    </div>
  );
}
