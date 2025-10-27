# hello-express-ts

```shell
npm install
npm run build
npm start
```

## OAuth2 + JWT protection

All endpoints under /customer are protected with OAuth2 and JWT. Configuration is read from .env:

- CLIENT_ID
- CLIENT_SECRET
- AUTHORIZATION_URL
- TOKEN_URL
- CALLBACK_URL

### Login flow

1) Start login in your browser:
   http://localhost:8000/auth/service/login

2) After authorizing, the callback returns a JSON with tokens (access_token and/or id_token).

3) Use the received JWT as a Bearer token to call the protected endpoints.

Example exporting the token and using curl:

```shell
# after completing login, copy the access_token or id_token from the JSON
export TOKEN="<paste-token-here>"
```

## CRUD operations through a REST interface

All these calls now require an Authorization header with the Bearer token:

### Create

```shell
# curl --json defaults to the POST method
curl -v --json '{"name":"Hello"}' -H "Authorization: Bearer $TOKEN" http://localhost:8000/customer

# within stackblitz open a new terminal and try this instead
curl -v -X POST --header "Content-Type: application/json" --header "Authorization: Bearer $TOKEN" --data '{"name":"Hello"}' http://localhost:8000/customer

```
### Retrieve

```shell
# Retrieve all customers
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/customer

# Retrieve a single customer
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/customer/1
```

### Update

```shell
curl -v -X PUT --json '{"name":"Hello1"}' -H "Authorization: Bearer $TOKEN" http://localhost:8000/customer/1

# within stackblitz try this instead
curl -v -X PUT --header "Content-Type: application/json" --header "Authorization: Bearer $TOKEN" --data '{"name":"Hello1"}' http://localhost:8000/customer/1

```

### Delete

```shell
curl -v -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:8000/customer/1

```
