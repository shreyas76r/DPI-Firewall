plugins {
    java
    application
    id("com.gradleup.shadow") version "9.5.0"  // Shadow 9.5+ required for Gradle 9.6
}

group = "com.bunde"
version = "1.0.0"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

// Force UTF-8 encoding for Java source files (Windows defaults to windows-1252
// which doesn't support Unicode chars used in our code comments/diagrams)
tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
}

application {
    mainClass.set("com.bunde.DpiFirewall")
}

repositories {
    mavenCentral()
}

dependencies {
    // JNA for WinDivert native calls
    implementation("net.java.dev.jna:jna:5.14.0")
    implementation("net.java.dev.jna:jna-platform:5.14.0")

    // Embedded web server (REST API + WebSocket + Static files)
    implementation("io.javalin:javalin:6.1.3")

    // JSON serialization
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.16.1")
    implementation("com.fasterxml.jackson.datatype:jackson-datatype-jsr310:2.16.1")

    // SQLite database
    implementation("org.xerial:sqlite-jdbc:3.45.3.0")

    // Logging
    implementation("ch.qos.logback:logback-classic:1.5.6")
    implementation("ch.qos.logback:logback-core:1.5.6")
    implementation("org.slf4j:slf4j-api:2.0.13")

    // Testing
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.assertj:assertj-core:3.25.3")
    testImplementation("org.mockito:mockito-core:5.11.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

tasks.jar {
    manifest {
        attributes["Main-Class"] = "com.bunde.DpiFirewall"
    }
}

// Shadow 9.x uses a different task API than 8.x
tasks.shadowJar {
    archiveBaseName.set("dpi-firewall")
    archiveClassifier.set("all")
    archiveVersion.set("")
    mergeServiceFiles()
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
}
