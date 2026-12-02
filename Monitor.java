package practice;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.*;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
@EnableScheduling
@RestController
public class Monitor {
    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final Set<String> allowedHosts;
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER).build();

    public Monitor(JdbcTemplate db, ObjectMapper json,
                   @Value("${monitor.allowed-hosts}") String hosts) {
        this.db = db;
        this.json = json;
        this.allowedHosts = new HashSet<>();
        for (String host : hosts.split(",")) {
            allowedHosts.add(host.strip().toLowerCase(Locale.ROOT));
        }
    }

    public static void main(String[] args) {
        SpringApplication.run(Monitor.class, args);
    }

    @Bean
    JdbcUserDetailsManager users(DataSource source) {
        return new JdbcUserDetailsManager(source);
    }

    @Bean
    BCryptPasswordEncoder passwords() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    ApplicationRunner initialAdmin(JdbcTemplate jdbc, BCryptPasswordEncoder encoder,
                                   @Value("${monitor.admin-password}") String password) {
        return args -> jdbc.update("""
                WITH created AS (
                    INSERT INTO users VALUES ('admin', ?, true)
                    ON CONFLICT DO NOTHING RETURNING username
                )
                INSERT INTO authorities SELECT username, 'ROLE_ADMIN' FROM created
                """, encoder.encode(password));
    }

    @Bean
    SecurityFilterChain apiSecurity(HttpSecurity http) throws Exception {
        return http.csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults()).build();
    }

    record Registration(String name, String url) {}
    record Target(long id, String name, String url) {}
    record Sample(Instant time, String reason) {}
    record Outage(Instant from, Instant to, List<String> reasons) {}
    record Report(long targetId, Instant from, Instant to, Double availabilityPercent,
                  long observedMillis, long unknownMillis, List<Outage> outages) {}

    @PostMapping("/api/admin/targets")
    @ResponseStatus(HttpStatus.CREATED)
    Target register(@RequestBody Registration input) {
        if (input.name() == null || input.name().isBlank() || input.name().length() > 120
                || input.url() == null || input.url().length() > 2048) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid name or URL");
        }
        URI uri;
        try {
            uri = URI.create(input.url());
        } catch (IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid URL");
        }
        if (!Set.of("http", "https").contains(Objects.toString(uri.getScheme(), ""))
                || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getFragment() != null
                || !allowedHosts.contains(uri.getHost().toLowerCase(Locale.ROOT))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "URL outside allowed hosts");
        }
        Long id = db.query("INSERT INTO targets(name,url) VALUES (?,?) ON CONFLICT DO NOTHING RETURNING id",
                rs -> rs.next() ? rs.getLong(1) : null, input.name().strip(), uri.toString());
        if (id == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "URL already registered");
        }
        return new Target(id, input.name().strip(), uri.toString());
    }

    @GetMapping("/api/targets")
    List<Target> targets() {
        return db.query("SELECT id,name,url FROM targets ORDER BY id",
                (rs, row) -> new Target(rs.getLong(1), rs.getString(2), rs.getString(3)));
    }

    @Scheduled(cron = "${monitor.cron}", zone = "UTC")
    void collect() {
        for (Target target : targets()) {
            String reason = probe(target);
            if (Thread.currentThread().isInterrupted()) return;
            db.update("INSERT INTO checks VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                    target.id(), Instant.now().atOffset(ZoneOffset.UTC), reason.equals("UP"), reason);
        }
    }

    private String probe(Target target) {
        var request = HttpRequest.newBuilder(URI.create(target.url()))
                .timeout(Duration.ofSeconds(5)).header("Accept", "application/json").GET().build();
        try {
            var response = client.send(request, HttpResponse.BodyHandlers.ofString());
            int status = response.statusCode();
            if (status >= 200 && status < 300 || status == 503) {
                try {
                    String state = json.readTree(response.body()).path("status").asText("");
                    return switch (state) {
                        case "UP" -> status == 503 ? "HTTP_503" : "UP";
                        case "DOWN", "OUT_OF_SERVICE", "UNKNOWN" -> state;
                        default -> status == 503 ? "HTTP_503" : "INVALID_STATUS";
                    };
                } catch (IOException ex) {
                    return status == 503 ? "HTTP_503" : "INVALID_JSON";
                }
            }
            return "HTTP_" + status;
        } catch (HttpTimeoutException ex) {
            return "TIMEOUT";
        } catch (IOException ex) {
            return "CONNECTION_ERROR";
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return "INTERRUPTED";
        }
    }

    @GetMapping("/api/targets/{id}/report")
    Report report(@PathVariable long id, @RequestParam Instant from, @RequestParam Instant to) {
        if (!from.isBefore(to) || to.isAfter(Instant.now())
                || Duration.between(from, to).compareTo(Duration.ofDays(366)) > 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid reporting interval");
        }
        if (Boolean.FALSE.equals(db.queryForObject(
                "SELECT EXISTS(SELECT 1 FROM targets WHERE id=?)", Boolean.class, id))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        List<Sample> samples = db.query("""
                SELECT measured_at, reason FROM (
                    (SELECT measured_at, reason FROM checks
                     WHERE target_id=? AND measured_at<=? ORDER BY measured_at DESC LIMIT 1)
                    UNION ALL
                    (SELECT measured_at, reason FROM checks
                     WHERE target_id=? AND measured_at>? AND measured_at<?)
                ) AS samples ORDER BY measured_at
                """, (rs, row) -> new Sample(rs.getObject(1, OffsetDateTime.class).toInstant(),
                        rs.getString(2)), id, from.atOffset(ZoneOffset.UTC),
                id, from.atOffset(ZoneOffset.UTC), to.atOffset(ZoneOffset.UTC));
        if (samples.isEmpty()) {
            return new Report(id, from, to, null, 0, Duration.between(from, to).toMillis(), List.of());
        }
        Instant first = samples.getFirst().time().isBefore(from) ? from : samples.getFirst().time();
        long observed = Duration.between(first, to).toMillis();
        long available = 0;
        var outages = new ArrayList<Outage>();
        var reasons = new LinkedHashSet<String>();
        Instant outageStart = null;
        for (int i = 0; i < samples.size(); i++) {
            Sample sample = samples.get(i);
            Instant start = sample.time().isBefore(from) ? from : sample.time();
            Instant end = i + 1 < samples.size() ? samples.get(i + 1).time() : to;
            if (sample.reason().equals("UP")) {
                available += Duration.between(start, end).toMillis();
                if (outageStart != null) {
                    outages.add(new Outage(outageStart, start, List.copyOf(reasons)));
                    reasons.clear();
                    outageStart = null;
                }
            } else {
                if (outageStart == null) outageStart = start;
                reasons.add(sample.reason());
            }
        }
        if (outageStart != null) outages.add(new Outage(outageStart, to, List.copyOf(reasons)));
        return new Report(id, from, to, observed == 0 ? null : available * 100.0 / observed,
                observed, Duration.between(from, first).toMillis(), outages);
    }
}
