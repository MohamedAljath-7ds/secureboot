package io.github.aljath.secureboot.autoconfigure;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SecureBootTestController {

    @GetMapping("/api/admin/dashboard")
    public String adminDashboard() {
        return "Admin access granted";
    }

    @GetMapping("/api/user/profile")
    public String userProfile() {
        return "User access granted";
    }
}