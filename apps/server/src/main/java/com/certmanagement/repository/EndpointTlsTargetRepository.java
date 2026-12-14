// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.repository;

import com.certmanagement.entity.EndpointTlsTargetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface EndpointTlsTargetRepository extends JpaRepository<EndpointTlsTargetEntity, Long> {

    List<EndpointTlsTargetEntity> findAllByOrganizationIdOrderByHostAscPortAsc(Long organizationId);

    List<EndpointTlsTargetEntity> findAllByOrganizationIdAndSource(Long organizationId, String source);

    List<EndpointTlsTargetEntity> findAllByOrganizationIdAndEndpointXrefIn(Long organizationId,
                                                                            Collection<String> endpointXrefs);

    Optional<EndpointTlsTargetEntity> findByEndpointXrefAndOrganizationId(String endpointXref, Long organizationId);

    boolean existsByOrganizationIdAndHostAndPort(Long organizationId, String host, int port);

    long countByOrganizationIdAndSource(Long organizationId, String source);
}
