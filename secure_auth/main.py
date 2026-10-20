from database import init_db, app
from auth_service import create_user, authenticate_user, access_protected_route, logout, query_logs
from session_manager import cleanup_expired_sessions
import socket

hostname = socket.gethostname()
ip = socket.gethostbyname(hostname)

print(f"Hostname: {hostname}")
print(f"IP: {ip}")

init_db()

with app.app_context():
    cleanup_expired_sessions()

    while True:
        print("\n\nSelect an option:")
        print("1. Create user")
        print("2. Login")
        print("3. Access protected route")
        print("4. Query logs")
        print("5. Logout")
        print("6. Exit")

        try:
            choice = int(input("\nEnter your choice: "))
            if choice == 1:
                create_user()
            elif choice == 2:
                authenticate_user(ip=ip)
            elif choice == 3:
                access_protected_route()
            elif choice == 4:
                query_logs()
            elif choice == 5:
                logout()
            elif choice == 6:
                break
            else:
                print("Invalid choice!")
        except ValueError:
            print("Invalid input!")