from database import init_db, app
from auth_service import create_user, authenticate_user, access_protected_route, logout, query_logs
from attack_simulator_old import simulate_bruteforce_func, simulate_rate_limit, simulate_totp_exhaustion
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
        print("4. Run attack simulation")
        print("5. Query logs")
        print("6. Logout")
        print("7. Exit")

        try:
            choice = int(input("\nEnter your choice: "))
            if choice == 1:
                create_user()
            elif choice == 2:
                authenticate_user(ip=ip)
            elif choice == 3:
                access_protected_route()
            elif choice == 4:
                print("Select an option:")
                print("1. Execute bruteforce attack")
                print("2. Execute rate limit attack")
                print("3. Execute totp exhaustion attack")

                try:
                    choice = int(input("Enter your choice: "))
                    if choice == 1:
                        simulate_bruteforce_func()
                    elif choice == 2:
                        simulate_rate_limit()
                    elif choice == 3:
                        simulate_totp_exhaustion()
                    else:
                        print("Invalid choice!")
                except ValueError:
                    print("Invalid input!")
            elif choice == 5:
                query_logs()
            elif choice == 6:
                logout()
            elif choice == 7:
                break
            else:
                print("Invalid choice!")
        except ValueError:
            print("Invalid input!")