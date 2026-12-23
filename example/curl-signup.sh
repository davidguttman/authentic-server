curl 'https://auth.scalehaus.io/auth/signup' -X POST -d '{
    "email": "chet@scalehaus.io",
    "password": "notswordfish",
    "confirmUrl": "https://admin.scalehaus.io/#/confirm"
}' -H 'Origin: https://admin.scalehaus.io' -H 'Content-Type: application/json'
