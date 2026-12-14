import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.ldap.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun main() {
    val ldapUrl = System.getenv("LDAP_URL") ?: "ldap://ldap:389"
    embeddedServer(Netty, port = 8080, host = "0.0.0.0") {
        install(Authentication) {
            basic("ldap") {
                realm = "ktor-ldap-poc"
                validate { credentials ->
                    ldapAuthenticate(
                        credentials,
                        ldapUrl,
                        "cn=%s,ou=users,dc=example,dc=org"
                    )
                }
            }
        }
        routing {
            authenticate("ldap") {
                get("/protected") {
                    call.respondText("AUTHENTICATED:${call.principal<UserIdPrincipal>()?.name}\n")
                }
            }
        }
    }.start(wait = true)
}
