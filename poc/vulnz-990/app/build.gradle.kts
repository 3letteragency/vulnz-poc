plugins {
    kotlin("jvm") version "2.3.21"
    application
}

repositories {
    mavenCentral()
}

val ktorVersion = findProperty("ktorVersion") as String

dependencies {
    implementation("io.ktor:ktor-server-core-jvm:$ktorVersion")
    implementation("io.ktor:ktor-server-netty-jvm:$ktorVersion")
    implementation("io.ktor:ktor-server-auth-jvm:$ktorVersion")
    implementation("io.ktor:ktor-server-auth-ldap-jvm:$ktorVersion")
    implementation("ch.qos.logback:logback-classic:1.5.20")
}

application {
    mainClass.set("MainKt")
}
