import React from "react";

export default function TlsView({ events = [] }) {
  return (
    <div className="bg-white dark:bg-[#071029] p-6 rounded shadow">
      <h2 className="text-2xl font-bold mb-4 dark:text-white">TLS Events</h2>

      {events.length === 0 ? (
        <div className="text-gray-500 dark:text-gray-300 py-10 text-center">
          No TLS events available.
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
                  Version
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Subject
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Issuer
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Src IP
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Dst IP
                </th>
              </tr>
            </thead>

            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {events.map((t, i) => (
                <tr
                  key={i}
                  className="hover:bg-gray-50 dark:hover:bg-gray-800 transition"
                >
                  <td className="px-4 py-3 text-sm dark:text-gray-300">
                    {new Date(t.timestamp).toLocaleString()}
                  </td>

                  <td className="px-4 py-3 text-sm dark:text-gray-300">
                    {t.tls?.version || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm dark:text-gray-300 break-all">
                    {t.tls?.subject || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm dark:text-gray-300 break-all">
                    {t.tls?.issuerdn || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm font-mono dark:text-gray-300">
                    {t.src_ip || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm font-mono dark:text-gray-300">
                    {t.dest_ip || "N/A"}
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
