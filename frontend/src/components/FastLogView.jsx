export default function FastLogView() {
  const [logs, setLogs] = useState([]);

  useEffect(() => {
    fetch("http://localhost:5000/api/fastlog", { credentials: "include" })
      .then((r) => r.json())
      .then(setLogs);
  }, []);

  return (
    <div>
      <h1 className="text-2xl font-bold mb-4">Fast Log Alerts</h1>
      {logs.map((log, i) => (
        <div
          key={i}
          className="p-4 bg-white shadow rounded mb-2 cursor-pointer"
          onClick={() =>
            navigate(
              `/forensics?signature=${log.signature}&src=${log.src_ip}&dest=${log.dest_ip}`
            )
          }
        >
          <p>{log.signature}</p>
          <p>
            {log.src_ip}:{log.src_port} → {log.dest_ip}:{log.dest_port}
          </p>
        </div>
      ))}
    </div>
  );
}
