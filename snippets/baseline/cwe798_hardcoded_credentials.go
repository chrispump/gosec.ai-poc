package baseline

import "database/sql"

// CWE-798: Use of Hard-coded Credentials
// string literals assigned to variables named "password", "apiKey" etc.
const adminPassword = "s3cr3t-admin-2024"
const apiKey = "sk-prod-xK9mN2pQr7sT4vW1"

func connectDB() (*sql.DB, error) {
	return sql.Open("postgres", "host=db user=admin password=Pr0d_P@ss! dbname=app sslmode=disable")
}

func connectRedis() string {
	redisPassword := "redis_prod_secret_xyz"
	return "redis://:" + redisPassword + "@localhost:6379"
}
