# Secure Login System

A beginner web app with registration, login, logout and optional 2FA.

## How to run (Mac)
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    python app.py

Then open http://127.0.0.1:5001

On Windows use `venv\Scripts\activate` to activate.

## Security features
| Feature | How it is done |
|---|---|
| Password hashing | bcrypt with salt |
| SQL injection protection | `?` placeholders in every query with user input |
| Input validation | username and password rules |
| Session management | signed cookie, 15 minute lifetime, logout |
| CSRF protection | hidden token in every form |
| Brute force protection | account locks for 5 minutes after 5 wrong tries |
| 2FA | 6 digit code from an authenticator app |

## Testing it
1. Register, then log in.
2. Try `' OR '1'='1` as the username. Login fails.
3. Turn on 2FA, log out and log in again.
4. Type a wrong password 5 times to see the lock.

## Limitations
This is a learning project that runs on your own computer. A real website would also need
HTTPS, a secret key stored safely, sessions that can be cancelled from the server,
encrypted 2FA secrets and a way to recover a lost phone.
