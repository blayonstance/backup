import React from "react";
import { RefreshCw } from "lucide-react";

export default function Navbar({ onRefresh, onToggleDark, dark }) {
  return (
    <div className="bg-white dark:bg-[#071029] border-b border-gray-200 dark:border-gray-800 px-6 py-4">
      <div className="flex justify-between items-center">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">
          Suricata Dashboard
        </h1>
        <div className="flex items-center gap-4">
          <button
            onClick={onRefresh}
            className="flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700"
          >
            <RefreshCw className="w-4 h-4" /> Refresh
          </button>
          <button
            onClick={onToggleDark}
            className="px-4 py-2 border rounded dark:text-white"
          >
            {dark ? "Light" : "Dark"}
          </button>
        </div>
      </div>
    </div>
  );
}
