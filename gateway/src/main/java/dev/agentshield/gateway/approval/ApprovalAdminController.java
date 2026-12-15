package dev.agentshield.gateway.approval;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The administrator's side of D8. Restricted to the {@code agentshield-admin} role (see SecurityConfig). */
@RestController
@RequestMapping("/admin/approvals")
public class ApprovalAdminController {

    public record Decision(String note) {}

    private final ApprovalService approvals;

    public ApprovalAdminController(ApprovalService approvals) {
        this.approvals = approvals;
    }

    @GetMapping
    public List<Map<String, Object>> list(@RequestParam(required = false) String status) {
        return approvals.list(status);
    }

    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable UUID id) {
        return approvals.get(id);
    }

    @PostMapping("/{id}/approve")
    public Map<String, Object> approve(@PathVariable UUID id, @AuthenticationPrincipal Jwt jwt, @RequestBody(required = false) Decision body) {
        return approvals.approve(id, human(jwt), body == null ? null : body.note());
    }

    @PostMapping("/{id}/reject")
    public Map<String, Object> reject(@PathVariable UUID id, @AuthenticationPrincipal Jwt jwt, @RequestBody(required = false) Decision body) {
        return approvals.reject(id, human(jwt), body == null ? null : body.note());
    }

    @PostMapping("/{id}/execute")
    public Map<String, Object> execute(@PathVariable UUID id, @AuthenticationPrincipal Jwt jwt) {
        return approvals.execute(id, human(jwt));
    }

    private static String human(Jwt jwt) {
        String name = jwt.getClaimAsString("preferred_username");
        return name != null ? name : jwt.getSubject();
    }
}
