package com.cyberaware.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Routes /admin cleanly to the static Admin Portal page.
 */
@Controller
public class AdminPageController {

    @GetMapping("/admin")
    public String adminPortal() {
        return "forward:/admin.html";
    }
}
