/**
 * SPDX-FileCopyrightText: (c) 2026 Liferay, Inc. https://liferay.com
 * SPDX-License-Identifier: LGPL-2.1-or-later OR LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06
 */

import {liferayConfig} from '../../liferay.config';
import {ApiHelpers, DataApiHelpers} from '../ApiHelpers';

type TPasswordPolicy = {
	name: string;
	passwordPolicyId: number;
};

export class JSONWebServicesPasswordPolicyApiHelper {
	readonly apiHelpers: ApiHelpers | DataApiHelpers;

	constructor(apiHelpers: ApiHelpers | DataApiHelpers) {
		this.apiHelpers = apiHelpers;
	}

	async addPasswordPolicy(name: string): Promise<TPasswordPolicy> {
		const passwordPolicy: TPasswordPolicy = await this._post(
			'/passwordpolicy/add-password-policy',
			{
				allowDictionaryWords: 'true',
				changeRequired: 'false',
				changeable: 'true',
				checkSyntax: 'false',
				description: '',
				expireable: 'false',
				graceLimit: '0',
				history: 'false',
				historyCount: '6',
				lockout: 'false',
				lockoutDuration: '0',
				maxAge: '0',
				maxFailure: '3',
				minAge: '0',
				minAlphanumeric: '0',
				minLength: '6',
				minLowerCase: '0',
				minNumbers: '0',
				minSymbols: '0',
				minUpperCase: '0',
				name,
				regex: '',
				resetFailureCount: '600',
				resetTicketMaxAge: '86400',
				warningTime: '0',
			}
		);

		if (this.apiHelpers instanceof DataApiHelpers) {
			this.apiHelpers.data.push({
				id: passwordPolicy.passwordPolicyId,
				type: 'passwordPolicy',
			});
		}

		return passwordPolicy;
	}

	async addPasswordPolicyOrganizations(
		passwordPolicyId: number,
		organizationIds: number[]
	) {
		return this._post('/organization/add-password-policy-organizations', {
			organizationIds: organizationIds.join(','),
			passwordPolicyId: String(passwordPolicyId),
		});
	}

	async addPasswordPolicyUsers(passwordPolicyId: number, userIds: number[]) {
		return this._post('/user/add-password-policy-users', {
			passwordPolicyId: String(passwordPolicyId),
			userIds: userIds.join(','),
		});
	}

	async deletePasswordPolicy(passwordPolicyId: number) {
		return this._post('/passwordpolicy/delete-password-policy', {
			passwordPolicyId: String(passwordPolicyId),
		});
	}

	private async _post(path: string, parameters: Record<string, string>) {
		return this.apiHelpers.post(
			`${liferayConfig.environment.baseUrl}/api/jsonws${path}`,
			{
				data: new URLSearchParams(parameters).toString(),
				failOnStatusCode: true,
				headers: await this.apiHelpers.getJSONWebServicesHeaders(),
			}
		);
	}
}
