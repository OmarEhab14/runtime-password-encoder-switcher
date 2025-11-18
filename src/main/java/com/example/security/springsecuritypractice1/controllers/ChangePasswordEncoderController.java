package com.example.security.springsecuritypractice1.controllers;

import com.example.security.springsecuritypractice1.config.DynamicDelegatingPasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
public class ChangePasswordEncoderController {
    @PostMapping("/set-encoder")
    public String setPasswordEncoder(@RequestParam String passwordEncoder) {
        DynamicDelegatingPasswordEncoder.getInstance().setIdForEncode(passwordEncoder);
        return "id for password encoder was set to " + DynamicDelegatingPasswordEncoder.getInstance().getIdForEncode() + " and I entered " + passwordEncoder;
    }
}
