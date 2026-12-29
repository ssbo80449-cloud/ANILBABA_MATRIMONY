
import mysql.connector
from werkzeug.security import generate_password_hash
from getpass import getpass
from config import DB_CONFIG


def create_admin():

    print("\n================================")
    print("   ANILBABA MATRIMONY")
    print("      ADMIN CREATION")
    print("================================\n")

    name = input("Enter admin name: ").strip()
    email = input("Enter admin email: ").strip().lower()
    password = getpass("Enter admin password: ")
    confirm_password = getpass("Confirm admin password: ")

    if not name or not email:
        print("Name and email are required.")
        return

    if len(password) < 8:
        print("Password must contain at least 8 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    hashed_password = generate_password_hash(password)

    db = None
    cursor = None

    try:
        db = mysql.connector.connect(**DB_CONFIG)
        cursor = db.cursor()

        cursor.execute(
            """
            INSERT INTO users
            (full_name, email, password, role)
            VALUES (%s, %s, %s, %s)
            """,
            (name, email, hashed_password, "admin")
        )

        db.commit()

        print("\nAdmin account created successfully!")
        print("Admin name:", name)
        print("Admin email:", email)
        print("You can now login to ANILBABA MATRIMONY.")

    except mysql.connector.IntegrityError:
        if db:
            db.rollback()
        print("\nThis email is already registered.")

    except mysql.connector.Error as error:
        if db:
            db.rollback()
        print("\nDatabase error:", error)

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


if __name__ == "__main__":
    create_admin()
