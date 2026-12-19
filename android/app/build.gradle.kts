import java.io.FileInputStream
import java.util.Properties
import org.gradle.api.tasks.Exec

plugins {
    id("com.android.application")
}

val releaseSigningFile = File(
    System.getProperty("user.home"),
    "aegis-agents/android-r1-release.signing.properties",
)
val releaseSigning = Properties()
if (releaseSigningFile.isFile) {
    FileInputStream(releaseSigningFile).use { releaseSigning.load(it) }
}

android {
    namespace = "org.aegis.android"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.aegis.android"
        minSdk = 29
        targetSdk = 36
        versionCode = 11
        versionName = "0.1.0-r11"
        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    signingConfigs {
        if (releaseSigningFile.isFile) {
            create("release") {
                storeFile = file(releaseSigning.getProperty("storeFile"))
                storePassword = releaseSigning.getProperty("storePassword")
                keyAlias = releaseSigning.getProperty("keyAlias")
                keyPassword = releaseSigning.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (releaseSigningFile.isFile) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        checkReleaseBuilds = false
    }

    // The own-server packages are already gzip -9, under an extension AGP
    // does not decompress. A second deflate pass does not shrink them.
    androidResources {
        noCompress += "aegispack"
    }
}

fun stageOwnServer(taskName: String, variant: String) =
    tasks.register<Exec>(taskName) {
        group = "aegis"
        description = "Verify sha256 and signatures, then gzip the $variant own-server packages into assets."
        val script = layout.projectDirectory.file("../scripts/stage-own-server-assets.py").asFile
        val outDir = layout.projectDirectory.dir("src/$variant/assets/own").asFile
        commandLine("python3", script.absolutePath, "--variant", variant, "--out", outDir.absolutePath)
        environment("AEGIS_PROVISION_BIN", System.getenv("AEGIS_PROVISION_BIN") ?: "")
        inputs.file(script)
        outputs.upToDateWhen { false }
    }

val stageOwnServerDebug = stageOwnServer("stageOwnServerDebug", "debug")
val stageOwnServerRelease = stageOwnServer("stageOwnServerRelease", "release")

// Always prepare attribution from the exact locked flat-file dependencies and
// every artifact Gradle resolves for the variant (the forced stdlib and what it
// brings), not the standalone compiler's fallback jar. The generator refuses
// any resolved artifact that android/gradle-runtime-dependencies.json does not pin.
fun stageApkNotices(variant: String, title: String) {
    val output = layout.buildDirectory.dir("generated/legalAssets/$variant")
    // AGP 9 refuses a Provider in the SourceSet API; the build directory is
    // fixed at configuration, so hand it the resolved File.
    android.sourceSets.getByName(variant).assets.srcDir(output.get().asFile)
    val legalTask = tasks.register<Exec>("stageApkNotices$title") {
        group = "aegis"
        outputs.upToDateWhen { false }
        doFirst {
            val runtime = configurations.getByName("${variant}RuntimeClasspath")
                .resolvedConfiguration.resolvedArtifacts
                .map { "--runtime=${it.moduleVersion.id.group}:${it.moduleVersion.id.name}:" +
                    "${it.moduleVersion.id.version}=${it.file.absolutePath}" }
                .sorted()
            commandLine(listOf("python3", "-I", "-B",
                layout.projectDirectory.file("../scripts/stage-apk-notices.py").asFile.absolutePath,
                "--libs", layout.projectDirectory.dir("libs").asFile.absolutePath,
                "--out", output.get().asFile.absolutePath) + runtime)
        }
    }
    tasks.matching { it.name == "merge${title}Assets" }.configureEach { dependsOn(legalTask) }
}
stageApkNotices("debug", "Debug")
stageApkNotices("release", "Release")

tasks.matching { task -> task.name == "mergeDebugAssets" }.configureEach {
    dependsOn(stageOwnServerDebug)
}
tasks.matching { task -> task.name == "mergeReleaseAssets" }.configureEach {
    dependsOn(stageOwnServerRelease)
}

val requireRustJni = tasks.register("requireRustJni") {
    description = "Fail if the prebuilt arm64 JNI library or the shell jar is missing."
    val library = layout.projectDirectory.file("src/main/jniLibs/arm64-v8a/libaegis_android_jni.so")
    val shell = layout.projectDirectory.file("libs/aegis-shell.jar")
    doLast {
        if (!library.asFile.isFile || !shell.asFile.isFile) {
            throw GradleException(
                "Missing ${library.asFile} or ${shell.asFile}. On mac-builder run android/scripts/build-rust-jni.sh. Gradle does not compile Rust or Kotlin.",
            )
        }
    }
}

tasks.matching { task ->
    task.name == "mergeDebugJniLibFolders" || task.name == "mergeReleaseJniLibFolders"
}.configureEach {
    dependsOn(requireRustJni)
}

// The owner signs release bytes outside this build (v3 rotation from r1).
// Packaging them unsigned needs -Paegis.unsignedRelease=true, and it refuses
// while a release signing file exists, so the two outputs are never mixed.
// AGP then writes app-release-unsigned.apk, which no device installs.
val unsignedRelease = providers.gradleProperty("aegis.unsignedRelease").orNull == "true"

tasks.matching { task ->
    task.name == "assembleRelease" || task.name == "signRelease" || task.name == "packageRelease"
}.configureEach {
    doFirst {
        if (unsignedRelease) {
            if (releaseSigningFile.isFile) {
                throw GradleException("An unsigned release refuses while release signing properties exist.")
            }
        } else if (!releaseSigningFile.isFile) {
            throw GradleException("Release signing properties are missing outside the repository.")
        }
    }
}

configurations.configureEach {
    // AGP requests kotlin-stdlib 2.2.10, which is not in the offline cache.
    resolutionStrategy.force("org.jetbrains.kotlin:kotlin-stdlib:2.3.20")
}

dependencies {
    implementation(fileTree("libs") { include("*.jar", "*.aar") })
}
