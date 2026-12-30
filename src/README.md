# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teachers can register and unregister students after signing in

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Configure teacher accounts. Copy `teachers.example.json` to `teachers.json` and add one entry per teacher:

   ```json
   {
     "teachers": [
       {
         "username": "teacher1",
         "password_hash": "pbkdf2_sha256$600000$<salt>$<hash>"
       }
     ]
   }
   ```

   Generate a password hash without placing the password in shell history:

   ```sh
   python -c 'import base64, getpass, hashlib, secrets; p=getpass.getpass("Teacher password: "); s=secrets.token_bytes(16); h=hashlib.pbkdf2_hmac("sha256", p.encode(), s, 600000); print(f"pbkdf2_sha256$600000${base64.urlsafe_b64encode(s).decode()}${base64.urlsafe_b64encode(h).decode()}")'
   ```

   `teachers.json` is ignored by Git. Set `SESSION_SECRET` to a long random value in production so sessions remain valid across application restarts. If it is unset, a temporary secret is generated at startup.

3. Run the application:

   ```
   python app.py
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities and registered students                          |
| GET    | `/auth/status`                                                    | Check whether the current browser is signed in as a teacher          |
| POST   | `/auth/login`                                                     | Sign in with a configured teacher username and password              |
| POST   | `/auth/logout`                                                    | Sign out the current browser                                        |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Register a student (teacher login required)                         |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher login required)                     |

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
