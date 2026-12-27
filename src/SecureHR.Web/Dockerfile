# Built from the repo root:  docker build -f src/SecureHR.Web/Dockerfile .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/SecureHR.Web -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /out .

# The base image's non-root user: if someone breaks in, they aren't root inside the container.
ENV DataFolder=/tmp/securehr
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "SecureHR.Web.dll"]
