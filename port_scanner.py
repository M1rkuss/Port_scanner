import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

TARGET_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443
]

SECURITY_WARNINGS = {
    21: "FTP — передача логинов и паролей в открытом виде",
    23: "Telnet — критический риск, нешифрованное удаленное управление",
    445: "SMB — частый вектор атак (EternalBlue / шифровальщики)",
    1433: "MSSQL — порт базы данных доступен извне",
    3306: "MySQL — порт базы данных доступен извне",
    3389: "RDP — высокий риск брутфорса и эксплойтов",
    5432: "PostgreSQL — порт базы данных доступен извне",
    6379: "Redis — часто работает без аутентификации при открытом доступе",
}


def grab_banner(sock: socket.socket, port: int) -> str:
    """Пытается получить ответ (баннер) от открытой сетевой службы."""
    try:
        if port in (80, 8080, 8443):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        raw_data = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        if raw_data:
            return raw_data.splitlines()[0][:80]
    except socket.error:
        pass
    return "Баннер скрыт или не передается"


def check_port(ip: str, port: int) -> dict | None:
    """Проверяет доступность одного TCP-порта."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.5)
        if sock.connect_ex((ip, port)) == 0:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"

            banner = grab_banner(sock, port)
            warning = SECURITY_WARNINGS.get(port, "")
            return {
                "port": port,
                "service": service,
                "banner": banner,
                "warning": warning,
            }
    return None


def run_scanner() -> None:
    print("=== Network Port & Service Security Scanner ===")
    print("Примечание: сканируйте только свои серверы или разрешенные полигоны.\n")

    target = input("Введите IP или домен (Enter для теста на scanme.nmap.org): ").strip()
    if not target:
        target = "scanme.nmap.org"

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[-] Ошибка: не удалось определить IP-адрес для '{target}'.")
        return

    print(f"\n[*] Цель: {target} ({target_ip})")
    print(f"[*] Проверка {len(TARGET_PORTS)} ключевых портов...")
    start_time = datetime.now()

    open_ports = []
    with ThreadPoolExecutor(max_workers=20) as executor:
        futures = [executor.submit(check_port, target_ip, port) for port in TARGET_PORTS]
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda item: item["port"])
    duration = (datetime.now() - start_time).total_seconds()

    print("\n--- Результаты сканирования ---")
    if not open_ports:
        print("Открытых портов из списка не обнаружено.")
    else:
        for item in open_ports:
            print(f"[+] Порт {item['port']:<5} ({item['service']:<8}) | Баннер: {item['banner']}")
            if item["warning"]:
                print(f"    [!] ВНИМАНИЕ: {item['warning']}")

    print(f"\n[*] Сканирование завершено за {duration:.2f} сек. Найдено открытых портов: {len(open_ports)}.")


if __name__ == "__main__":
    run_scanner()
