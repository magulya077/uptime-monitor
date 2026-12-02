FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY Monitor.java application.properties schema.sql ./
RUN mvn -B package
FROM eclipse-temurin:21-jre
COPY --from=build /app/target/uptime-monitor-1.0.0.jar /app.jar
USER 10001
ENTRYPOINT ["java", "-jar", "/app.jar"]
