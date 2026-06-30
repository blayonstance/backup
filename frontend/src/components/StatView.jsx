import React from "react";

export default function StatsView({ events = [] }) {
  return (
    <div className="bg-white dark:bg-[#071029] p-6 rounded shadow">
      <h2 className="text-2xl font-bold mb-4 dark:text-white">
        Suricata Statistics
      </h2>

      {events.length === 0 ? (
        <div className="text-gray-500 dark:text-gray-300 py-10 text-center">
          No statistics events available.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
            <thead className="bg-gray-100 dark:bg-gray-800">
              <tr>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Timestamp
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Decoder Stats
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Flow Stats
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Detect Stats
                </th>
              </tr>
            </thead>

            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {events.map((s, i) => (
                <tr
                  key={i}
                  className="hover:bg-gray-50 dark:hover:bg-gray-800 transition"
                >
                  <td className="px-4 py-3 text-sm dark:text-gray-300">
                    {new Date(s.timestamp).toLocaleString()}
                  </td>

                  <td className="px-4 py-3 text-sm whitespace-pre-wrap dark:text-gray-300">
                    {s.stats?.decoder
                      ? JSON.stringify(s.stats.decoder, null, 2)
                      : "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm whitespace-pre-wrap dark:text-gray-300">
                    {s.stats?.flow
                      ? JSON.stringify(s.stats.flow, null, 2)
                      : "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm whitespace-pre-wrap dark:text-gray-300">
                    {s.stats?.detect
                      ? JSON.stringify(s.stats.detect, null, 2)
                      : "N/A"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
