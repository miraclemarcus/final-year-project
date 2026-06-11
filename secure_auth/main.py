from database import init_db, app
from auth_service import create_user, authenticate_user
from attack_simulator import simulate_bruteforce_func, simulate_rate_limit, simulate_totp_exhaustion

init_db()

with app.app_context():

    while True:
        print("Select an option:")
        print("1. Create user")
        print("2. Login")
        print("3. Run attack simulation")
        print("4. Exit")
        try:
            choice = int(input("Enter your choice: "))
            if choice == 1:
                create_user()
            elif choice == 2:
                authenticate_user(ip="127.0.0.1")
            elif choice == 3:
                print("Select an option:")
                print("1. Simulate bruteforce")
                print("2. Simulate rate limit")
                print("3. Simulate totp exhaustion")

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
            elif choice == 4:
                break
            else:
                print("Invalid choice!")
        except ValueError:
            print("Invalid input!")



