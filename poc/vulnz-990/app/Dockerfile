ARG KTOR_VERSION=3.6.1
FROM gradle:9.7.1-jdk17 AS build
ARG KTOR_VERSION
WORKDIR /app
COPY . .
RUN gradle -PktorVersion=${KTOR_VERSION} installDist --no-daemon

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/build/install/ktor-ldap-poc /app
EXPOSE 8080
ENTRYPOINT ["/app/bin/ktor-ldap-poc"]
