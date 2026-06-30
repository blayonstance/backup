import React from "react";

export default function HttpView({ events = [] }) {
  return (
    <div className="bg-white dark:bg-[#071029] p-6 rounded shadow">
      <h2 className="text-2xl font-bold mb-4 dark:text-white">HTTP Events</h2>

      {events.length === 0 ? (
        <div className="text-gray-500 dark:text-gray-300 py-10 text-center">
          No HTTP events available.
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
                  Method
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  Hostname
                </th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase dark:text-white">
                  URL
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
              {events.map((h, i) => (
                <tr
                  key={i}
                  className="hover:bg-gray-50 dark:hover:bg-gray-800 transition"
                >
                  <td className="px-4 py-3 text-sm dark:text-gray-300">
                    {new Date(h.timestamp).toLocaleString()}
                  </td>

                  <td className="px-4 py-3 text-sm dark:text-gray-300">
                    {h.http?.http_method || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm dark:text-gray-300">
                    {h.http?.hostname || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm dark:text-gray-300 break-all">
                    {h.http?.url || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm font-mono dark:text-gray-300">
                    {h.src_ip || "N/A"}
                  </td>

                  <td className="px-4 py-3 text-sm font-mono dark:text-gray-300">
                    {h.dest_ip || "N/A"}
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
